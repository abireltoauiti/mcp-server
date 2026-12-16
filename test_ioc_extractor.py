import time

from ioc_extractor import extract_iocs, refang

SYSMON = (
    "Image: C:\\Users\\victim\\Downloads\\payload.exe "
    "Hashes=SHA1=da39a3ee5e6b4b0d3255bfef95601890afd80709,"
    "MD5=d41d8cd98f00b204e9800998ecf8427e,"
    "SHA256=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855,"
    "IMPHASH=aabbccddeeff00112233445566778899 "
    "DestinationIp: 185.220.101.4 SourceIp: 192.168.10.100"
)


def test_ip_validation_rejects_garbage():
    r = extract_iocs("bad 999.1.1.1 and 1.2.3 and version 10.0.19041.1234 and 1.2.3.4.5 ok 8.8.8.8.")
    assert r.ipv4 == ["8.8.8.8"]


def test_ipv6_and_false_positives():
    r = extract_iocs("from ::1 and 2001:db8::1 at 12:30:45 mac 00:11:22:33:44:55 std::string")
    assert set(r.ipv6) == {"::1", "2001:db8::1"}


def test_public_ips_excludes_lab_ranges():
    r = extract_iocs(SYSMON)
    assert set(r.ipv4) == {"185.220.101.4", "192.168.10.100"}
    assert r.public_ips == ["185.220.101.4"]
    assert extract_iocs(SYSMON, include_private_ips=False).ipv4 == ["185.220.101.4"]


def test_hashes_and_imphash_excluded():
    r = extract_iocs(SYSMON)
    assert r.md5 == ["d41d8cd98f00b204e9800998ecf8427e"]
    assert r.sha1 == ["da39a3ee5e6b4b0d3255bfef95601890afd80709"]
    assert r.sha256 == ["e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"]
    assert "aabbccddeeff00112233445566778899" not in r.md5


def test_sha256_does_not_leak_into_md5_or_sha1():
    h = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    r = extract_iocs(h.upper())
    assert r.sha256 == [h] and r.md5 == [] and r.sha1 == []


def test_all_digit_numbers_are_not_hashes():
    assert extract_iocs("id=" + "1" * 32).md5 == []


def test_urls_and_domains():
    r = extract_iocs('GET http://evil.example.org/a/payload.exe?x=1). Also visit c2.badsite.ru, user@mail.phish.com')
    assert r.urls == ["http://evil.example.org/a/payload.exe?x=1"]
    assert "evil.example.org" in r.domains
    assert "c2.badsite.ru" in r.domains
    assert "mail.phish.com" in r.domains
    assert "payload.exe" not in r.domains


def test_filenames_are_not_domains():
    r = extract_iocs("cmd.exe setup.py index.php evil.dll config.json C:\\Windows\\System32\\kernel32.dll")
    assert r.domains == []


def test_email_local_part_not_a_domain():
    r = extract_iocs("john.doe@evil.com")
    assert r.domains == ["evil.com"]


def test_url_with_ip_host():
    r = extract_iocs("curl http://45.33.32.156:8080/x.sh")
    assert r.ipv4 == ["45.33.32.156"]
    assert r.domains == []
    assert r.urls == ["http://45.33.32.156:8080/x.sh"]


def test_refang_defanged_forms():
    text = "hxxps://evil[.]com/login 1[.]2[.]3[.]4 bad(.)org user[@]evil[.]net"
    assert "https://evil.com/login" in refang(text)
    r = extract_iocs(text)
    assert r.ipv4 == ["1.2.3.4"]
    assert {"evil.com", "bad.org", "evil.net"} <= set(r.domains)
    assert r.urls == ["https://evil.com/login"]


def test_dedup_and_sorted():
    r = extract_iocs("8.8.8.8 8.8.8.8 1.1.1.1")
    assert r.ipv4 == ["1.1.1.1", "8.8.8.8"]


def test_empty_and_non_str():
    assert extract_iocs("").is_empty
    assert extract_iocs(None).is_empty  # type: ignore[arg-type]
    assert extract_iocs("nothing interesting here").is_empty


def test_caps_and_truncation():
    text = " ".join(f"10.{i // 256}.{i % 256}.1" for i in range(500))
    r = extract_iocs(text)
    assert len(r.ipv4) == 200 and r.truncated


def test_pathological_input_is_fast():
    for payload in ("a-" * 50_000, "a." * 50_000, "1." * 50_000, ":" * 50_000, "a" * 200_000):
        t0 = time.perf_counter()
        extract_iocs(payload)
        assert time.perf_counter() - t0 < 2.0, payload[:10]