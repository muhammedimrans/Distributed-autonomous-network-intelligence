#!/usr/bin/env python3
"""Build an ADR 0010 network_attribution dataset for an Admin DA.

Input: GeoLite2-class CSV exports (or any files with the same columns):

  --asn        ASN blocks:      network,autonomous_system_number,autonomous_system_organization
  --country    country blocks:  network,geoname_id,registered_country_geoname_id,...
  --locations  locations:       geoname_id,...,country_iso_code,...

Several --asn / --country files may be given (e.g. IPv4 and IPv6 exports).

Output (stdout or --out): `network,as_number,provider,country`, one row
per ASN block, with the country taken from the most specific country block
containing the ASN block's first address. An ASN block with no country is
omitted (unknown stays unknown - ADR 0010 section 2). Point the Admin DA's
`network_attribution_dataset` at the result; refresh it periodically.

Everything happens locally: no network access (ADR 0010 section 3).
"""

import argparse
import csv
import ipaddress
import sys


def read_rows(path):
    with open(path, newline="", encoding="utf-8") as f:
        yield from csv.DictReader(f)


def load_locations(paths):
    iso = {}
    for p in paths:
        for r in read_rows(p):
            code = (r.get("country_iso_code") or "").strip().upper()
            if len(code) == 2 and code.isalpha():
                iso[r["geoname_id"]] = code
    return iso


def load_countries(paths, iso):
    by_len = {}
    for p in paths:
        for r in read_rows(p):
            gid = r.get("geoname_id") or r.get("registered_country_geoname_id")
            code = iso.get(gid or "")
            if not code:
                continue
            net = ipaddress.ip_network(r["network"].strip(), strict=False)
            by_len.setdefault((net.version, net.prefixlen), {})[int(net.network_address)] = code
    return by_len


def country_of(ip, by_len):
    bits = 32 if ip.version == 4 else 128
    value = int(ip)
    for plen in range(bits, -1, -1):
        table = by_len.get((ip.version, plen))
        if not table:
            continue
        masked = value & (((1 << plen) - 1) << (bits - plen)) if plen else 0
        code = table.get(masked)
        if code:
            return code
    return None


def build(asn_paths, country_paths, location_paths):
    iso = load_locations(location_paths)
    countries = load_countries(country_paths, iso)
    out = []
    for p in asn_paths:
        for r in read_rows(p):
            try:
                net = ipaddress.ip_network(r["network"].strip(), strict=False)
                asn = int(r["autonomous_system_number"])
            except (KeyError, ValueError):
                continue
            if asn == 0:
                continue
            code = country_of(net.network_address, countries)
            if not code:
                continue
            provider = " ".join((r.get("autonomous_system_organization") or "").split())
            out.append(f"{net},{asn},{provider},{code}")
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--asn", action="append", required=True)
    ap.add_argument("--country", action="append", required=True)
    ap.add_argument("--locations", action="append", required=True)
    ap.add_argument("--out")
    a = ap.parse_args()
    rows = build(a.asn, a.country, a.locations)
    text = "network,as_number,provider,country\n" + "\n".join(rows) + "\n"
    if a.out:
        with open(a.out, "w", encoding="utf-8") as f:
            f.write(text)
    else:
        sys.stdout.write(text)
    print(f"{len(rows)} networks written", file=sys.stderr)


if __name__ == "__main__":
    main()
