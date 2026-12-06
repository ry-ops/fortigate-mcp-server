"""Retries on a busy FortiGate, Kubernetes list paging and Proxmox lookups."""

import httpx
import pytest

from fortigate_mcp import client as client_mod
from fortigate_mcp.integrations import kube, pve


@pytest.fixture(autouse=True)
def no_wait(monkeypatch):
    monkeypatch.setattr(client_mod, "RETRY_DELAYS", (0, 0, 0))


def _client(fgt, handler):
    c, _ = fgt
    c.client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    return c


async def test_get_retries_on_503_and_connection_errors(fgt):
    seen = []

    def handler(request):
        seen.append(request.method)
        if len(seen) == 1:
            raise httpx.ConnectError("refused")
        if len(seen) == 2:
            return httpx.Response(503, json={"status": "error"})
        return httpx.Response(200, json={"results": {"ok": True}})

    c = _client(fgt, handler)
    assert (await c.get("/api/v2/monitor/system/status"))["results"] == {"ok": True}
    assert seen == ["GET", "GET", "GET"]


async def test_get_gives_up_after_the_last_attempt(fgt):
    seen = []

    def handler(request):
        seen.append(1)
        return httpx.Response(503, json={"status": "error"})

    c = _client(fgt, handler)
    with pytest.raises(client_mod.FortiGateAPIError, match="503"):
        await c.get("/api/v2/monitor/system/status")
    assert len(seen) == len(client_mod.RETRY_DELAYS) + 1


async def test_writes_are_never_retried(fgt):
    seen = []

    def handler(request):
        seen.append(request.method)
        return httpx.Response(503, json={"status": "error"})

    c = _client(fgt, handler)
    with pytest.raises(client_mod.FortiGateAPIError):
        await c.post("/api/v2/cmdb/firewall/address", {"name": "x"})
    assert seen == ["POST"]


async def test_kube_lists_follow_continue_tokens():
    pages = {
        "": {"items": [{"n": 1}], "metadata": {"continue": "abc"}},
        "abc": {"items": [{"n": 2}], "metadata": {}},
    }

    def handler(req: httpx.Request) -> httpx.Response:
        assert req.url.params["limit"] == str(kube.PAGE_SIZE)
        return httpx.Response(200, json=pages[req.url.params.get("continue", "")])

    k = kube.KubeClient.__new__(kube.KubeClient)
    k.client = httpx.AsyncClient(base_url="https://k8s.test", transport=httpx.MockTransport(handler))
    assert await k.items("/api/v1/nodes") == [{"n": 1}, {"n": 2}]


async def test_proxmox_reads_every_guest_config():
    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path.endswith("/cluster/resources"):
            return httpx.Response(
                200,
                json={
                    "data": [
                        {"type": "qemu", "node": "pve", "vmid": 100, "name": "k3s-1"},
                        {"type": "lxc", "node": "pve", "vmid": 101, "name": "dns"},
                        {"type": "storage", "node": "pve"},
                    ]
                },
            )
        vmid = req.url.path.split("/")[-2]
        mac = {"100": "BC:24:11:00:00:01", "101": "BC:24:11:00:00:02"}[vmid]
        return httpx.Response(200, json={"data": {"net0": f"virtio={mac},bridge=vmbr0"}})

    lk = pve.ProxmoxLookup.__new__(pve.ProxmoxLookup)
    lk.client = httpx.AsyncClient(
        base_url="https://pve.test/api2/json", transport=httpx.MockTransport(handler)
    )
    lk._by_mac, lk._loaded = {}, 0.0
    found = await lk.by_mac()
    assert {v["name"] for v in found.values()} == {"k3s-1", "dns"}
