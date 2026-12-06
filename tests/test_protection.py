"""Protection tools: threat feeds, URL and DNS domain lists, ACME admin certificate."""

import pytest

from fortigate_mcp.tools import protection

URLFILTER = "/api/v2/cmdb/webfilter/urlfilter"


async def test_threat_feed_create_validates_and_masks(fgt):
    c, rec = fgt
    with pytest.raises(ValueError, match="needs category"):
        await protection.handle(
            "create_threat_feed", {"name": "F", "type": "domain", "resource": "https://x.test/l.txt"}, c
        )
    with pytest.raises(ValueError, match="http"):
        await protection.handle(
            "create_threat_feed", {"name": "F", "type": "address", "resource": "ftp://x"}, c
        )
    await protection.handle(
        "create_threat_feed",
        {"name": "F", "type": "address", "resource": "https://x.test/ips.txt", "refresh_rate": 60},
        c,
    )
    assert rec.body() == {
        "name": "F",
        "type": "address",
        "resource": "https://x.test/ips.txt",
        "status": "enable",
        "refresh-rate": 60,
    }
    rec.respond(
        "GET", "/api/v2/cmdb/system/external-resource", 200, {"results": [{"name": "F", "password": "ENC x"}]}
    )
    assert (await protection.handle("list_threat_feeds", {}, c))[0]["password"] == "<set>"


async def test_url_entries_create_the_list_and_skip_duplicates(fgt):
    c, rec = fgt
    rec.respond("GET", URLFILTER, 200, {"results": [{"id": 4, "name": "other", "entries": []}]})
    out = await protection.handle(
        "add_url_filter_entries", {"list": "BLOCK", "urls": ["a.test", "b.test"]}, c
    )
    posts = [(r.url.path, rec.body(i)) for i, r in enumerate(rec.requests) if r.method == "POST"]
    assert posts[0] == (URLFILTER, {"id": 5, "name": "BLOCK"})
    assert posts[1] == (
        f"{URLFILTER}/5/entries",
        {"id": 1, "url": "a.test", "type": "simple", "action": "block", "status": "enable"},
    )
    assert out["added"] == ["a.test", "b.test"] and out["created_list"]["id"] == 5
    rec.respond(
        "GET",
        URLFILTER,
        200,
        {"results": [{"id": 5, "name": "BLOCK", "entries": [{"id": 1, "url": "a.test"}]}]},
    )
    out = await protection.handle("add_url_filter_entries", {"list": "BLOCK", "urls": ["a.test"]}, c)
    assert out["already_present"] == ["a.test"] and out["added"] == []
    out = await protection.handle("remove_url_filter_entries", {"list": "BLOCK", "urls": ["a.test", "zz"]}, c)
    assert rec.requests[-1].method == "DELETE" and rec.requests[-1].url.path == f"{URLFILTER}/5/entries/1"
    assert out == {"list": "BLOCK", "removed": ["a.test"], "not_found": ["zz"]}


async def test_dns_entries(fgt):
    c, rec = fgt
    rec.respond(
        "GET",
        "/api/v2/cmdb/dnsfilter/domain-filter",
        200,
        {"results": [{"id": 1, "name": "ADS", "entries": []}]},
    )
    await protection.handle(
        "add_dns_filter_entries", {"list": "ADS", "domains": ["*.ads.test"], "match": "wildcard"}, c
    )
    assert rec.body() == {
        "id": 1,
        "domain": "*.ads.test",
        "type": "wildcard",
        "action": "block",
        "status": "enable",
    }


async def test_acme_dry_run_and_admin_certificate_confirm(fgt):
    c, rec = fgt
    rec.respond(
        "GET",
        "/api/v2/monitor/license/status",
        200,
        {"results": {"vm": {"status": "vm_eval", "valid": True}}},
    )
    out = await protection.handle(
        "request_acme_certificate",
        {"name": "LE", "domain": "fgt.example.com", "email": "a@example.com", "interface": "port1"},
        c,
    )
    assert out["dry_run"] is True and "warning" in out
    assert out["requests"][1]["body"]["enroll-protocol"] == "acme2"
    assert not any(r.method in ("PUT", "POST") for r in rec.requests)
    with pytest.raises(ValueError, match="confirm=true"):
        await protection.handle("use_admin_certificate", {"name": "LE"}, c)
    rec.respond("GET", "/api/v2/cmdb/vpn.certificate/local/LE", 200, {"results": [{"name": "LE"}]})
    await protection.handle("use_admin_certificate", {"name": "LE", "confirm": True}, c)
    assert rec.body() == {"admin-server-cert": "LE"}
