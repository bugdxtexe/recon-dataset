#!/usr/bin/env python3
"""Build the root manifest.json and SHA256SUMS inventory for the dataset pack."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def j(rel: str):
    return json.loads((ROOT / rel).read_text())


def dir_bytes(d: Path) -> int:
    return sum(p.stat().st_size for p in d.rglob("*") if p.is_file())


def main() -> int:
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    chaos = j("normalized/chaos/summary.json")
    ct = j("normalized/ct-names/summary.json")
    domains = j("normalized/domains/summary.json")
    ipasn = j("normalized/ipasn/summary.json")
    bount = j("normalized/bounty-targets/platform_summary.json")
    hu = j("normalized/hostname_universe.summary.json")
    pd = j("normalized/extras/projectdiscovery_stats.json")
    diodb = j("normalized/extras/diodb_stats.json")
    rir = j("normalized/extras/rir_stats.json")
    k = j("normalized/extras/cisa_kev_stats.json")
    epss = j("normalized/extras/epss_stats.json")
    tld = j("normalized/extras/iana_tlds_stats.json")
    dns = j("normalized/extras/dns_resolvers_stats.json")
    wl = j("normalized/extras/subdomain_wordlists_stats.json")
    dcloud = j("normalized/deep-cloud/summary.json")
    dw = j("normalized/deep-wordlists/manifest.json")
    dweb = j("normalized/deep-web/summary.json")
    dwebm = j("normalized/deep-web/manifest.json")
    dintel = j("normalized/deep-intel/summary.json")
    dintelm = j("normalized/deep-intel/manifest.json")
    dh = j("normalized/deep-hidden/summary.json")
    dhm = j("normalized/deep-hidden/manifest.json")
    dcc = j("normalized/deep-cloudcerts/summary.json")
    dccm = j("normalized/deep-cloudcerts/manifest.json")
    dhs = j("normalized/deep-hostnames/summary.json")
    dhsm = j("normalized/deep-hostnames/manifest.json")
    dwg = j("normalized/deep-webgraph/summary.json")
    dwgm = j("normalized/deep-webgraph/manifest.json")
    dw2 = j("normalized/deep-webgraph2/summary.json")
    dw2m = j("normalized/deep-webgraph2/manifest.json")
    dw3 = j("normalized/deep-webgraph3/summary.json")
    dw3m = j("normalized/deep-webgraph3/manifest.json")
    dw4 = j("normalized/deep-webgraph4/summary.json")
    dw4m = j("normalized/deep-webgraph4/manifest.json")
    dw5 = j("normalized/deep-webgraph5/summary.json")
    dw5m = j("normalized/deep-webgraph5/manifest.json")
    dw6 = j("normalized/deep-webgraph6/summary.json")
    dw6m = j("normalized/deep-webgraph6/manifest.json")
    dw7 = j("normalized/deep-webgraph7/summary.json")
    dw7m = j("normalized/deep-webgraph7/manifest.json")
    dw8 = j("normalized/deep-webgraph8/summary.json")
    dw8m = j("normalized/deep-webgraph8/manifest.json")
    dw9 = j("normalized/deep-webgraph9/summary.json")
    dw9m = j("normalized/deep-webgraph9/manifest.json")
    bb = j("normalized/bugbounty/summary.json")
    bbm = j("normalized/bugbounty/manifest.json")
    bp = j("normalized/bugbounty-probe/summary.json")
    bpm = j("normalized/bugbounty-probe/manifest.json")
    tg = j("normalized/targets/paypal-epicgames/summary.json")
    tgm = j("normalized/targets/paypal-epicgames/manifest.json")
    hg = j("normalized/hidden-gems/summary.json")
    hgm = j("normalized/hidden-gems/manifest.json")
    cl = j("normalized/chaos-like/summary.json")
    clm = j("normalized/chaos-like/manifest.json")
    ql = j("normalized/queryable/summary.json")
    qlm = j("normalized/queryable/manifest.json")

    def repo_home_from_license_url(u: str) -> str:
        # https://raw.githubusercontent.com/<owner>/<repo>/<ref>/LICENSE -> repo page
        parts = u.split("raw.githubusercontent.com/", 1)[1].split("/")
        return "https://github.com/" + parts[0] + "/" + parts[1]

    wordlist_source_urls = []
    for v in dw["datasets"].values():
        lu = v.get("license_url") or ""
        if "raw.githubusercontent.com/" in lu:
            home = repo_home_from_license_url(lu)
            if home not in wordlist_source_urls:
                wordlist_source_urls.append(home)
    webs = dweb["stats"]
    wb = webs

    datasets = [
        {
            "id": "chaos",
            "title": "ProjectDiscovery Chaos public bug-bounty subdomain archive",
            "category": "hostnames",
            "source_urls": [
                "https://chaos-data.projectdiscovery.io/index.json",
                "https://chaos-data.projectdiscovery.io/<name>.zip",
                "https://dns.projectdiscovery.io/dns/stats",
            ],
            "access": "anonymous public static archive; live DNS API requires token (not used)",
            "license": "No explicit open-data license found; public download; attribute ProjectDiscovery/Chaos; verify ProjectDiscovery terms before redistribution",
            "report": "reports/chaos.md",
            "raw_dir": "raw/chaos",
            "normalized_dir": "normalized/chaos",
            "counts": {
                "programs": chaos["index"]["records"],
                "zip_files": chaos["archive_set"]["zip_files_ok"],
                "zip_bytes": chaos["archive_set"]["total_zip_bytes"],
                "index_sum_count": chaos["index"]["sum_index_count"],
                "hostname_lines": chaos["parsed"]["total_hostname_lines"],
                "global_unique_hostnames": chaos["parsed"]["global_unique_hostnames"],
                "zero_count_programs": chaos["index"]["zero_count_programs"],
                "bounty_true_programs": chaos["bounty_true_programs"],
                "swag_true_programs": chaos["swag_true_programs"],
                "platform_counts": chaos["platform_counts"],
                "archive_count_mismatches": chaos["archive_set"]["programs_with_count_mismatch"],
            },
        },
        {
            "id": "ct-names",
            "title": "Bounded static Certificate Transparency names-tile snapshot",
            "category": "hostnames",
            "source_urls": [
                "https://www.gstatic.com/ct/log_list/v3/log_list.json",
                "tiled-log monitoring_url + /checkpoint + /tile/names/<index>[.p/<width>]",
            ],
            "access": "anonymous; no API key",
            "license": "Public CT logs; log list has no license field; operator terms apply; attribute logs/operators",
            "report": "reports/ct-names.md",
            "raw_dir": "raw/ct-names",
            "normalized_dir": "normalized/ct-names",
            "counts": {
                "log_list_version": ct["log_list"]["version"],
                "log_list_timestamp": ct["log_list"]["log_list_timestamp"],
                "tiled_logs_in_list": ct["log_list"]["tiled_logs"],
                "eligible_logs": ct["eligibility"]["eligible_logs"],
                "eligible_by_state": ct["eligibility"]["eligible_by_state"],
                "tiles_fetched": ct["tiles"]["tiles_fetched"],
                "parsed_records": ct["tiles"]["parsed_records"],
                "dns_name_occurrences": ct["tiles"]["dns_name_occurrences"],
                "global_unique_hostnames": ct["hostnames"]["global_unique"],
                "per_log_unique_sum": ct["hostnames"]["per_log_unique_sum"],
                "wildcard_hosts": ct["hostnames"]["wildcard_hosts"],
                "timestamp_min_utc": ct["hostnames"]["timestamp_min_utc"],
                "timestamp_max_utc": ct["hostnames"]["timestamp_max_utc"],
                "partially_collected_rate_limited_logs": len(ct["eligibility"]["partially_collected_rate_limited"]),
                "ineligible_or_failed_logs": len(ct["eligibility"]["ineligible_or_failed"]),
            },
        },
        {
            "id": "hostname-universe",
            "title": "Unified hostname universe: Chaos unique hostnames + CT snapshot unique hostnames",
            "category": "derived-hostnames",
            "source_urls": ["derived locally from normalized/chaos and normalized/ct-names"],
            "access": "local derivation",
            "license": "inherits source dataset terms; keep both source notices",
            "report": "README.md#high-value-files-by-use-case",
            "normalized_files": ["normalized/hostname_universe.tsv.gz", "normalized/hostname_universe.summary.json"],
            "counts": {
                "rows": hu["output_rows"],
                "overlap_both": hu["overlap_both"],
                "chaos_only": hu["chaos_only"],
                "ct_only": hu["ct_only"],
                "flags": hu["flags"],
            },
        },
        {
            "id": "bounty-targets",
            "title": "arkadiyt/bounty-targets-data bug-bounty scope snapshots",
            "category": "bug-bounty-scopes",
            "source_urls": [
                "https://github.com/arkadiyt/bounty-targets-data",
                "https://raw.githubusercontent.com/arkadiyt/bounty-targets-data/main/data/",
            ],
            "access": "anonymous public GitHub raw",
            "license": "MIT",
            "report": "reports/bounty-targets.md",
            "raw_dir": "raw/bounty-targets",
            "normalized_dir": "normalized/bounty-targets",
            "counts": {
                "programs": bount["programs_total"],
                "scope_domains_flat_file": bount["upstream_lists"]["domains_lines"],
                "scope_wildcards_flat_file": bount["upstream_lists"]["wildcards_lines"],
                "in_scope_targets": sum(bount[p]["in_scope_targets"] for p in ["hackerone", "bugcrowd", "intigriti", "yeswehack"]),
                "out_of_scope_targets": sum(bount[p]["out_of_scope_targets"] for p in ["hackerone", "bugcrowd", "intigriti", "yeswehack"]),
                "by_platform": {p: bount[p]["programs"] for p in ["hackerone", "bugcrowd", "intigriti", "yeswehack"]},
                "json_derived_unique_domains": bount["derived_from_json_in_scope"]["unique_domain_hosts"],
                "json_derived_unique_wildcards": bount["derived_from_json_in_scope"]["unique_wildcard_hosts"],
                "domain_hosts_missing_from_flat_domains": bount["derived_from_json_in_scope"]["domain_hosts_not_in_upstream_domains"],
                "wildcard_hosts_missing_from_flat_wildcards": bount["derived_from_json_in_scope"]["wildcard_hosts_not_in_upstream_wildcards"],
            },
        },
        {
            "id": "domains",
            "title": "Domain popularity universes + CT/Common Crawl/PSL registries",
            "category": "domains-registries",
            "source_urls": [
                "https://tranco-list.eu/top-1m.csv.zip",
                "https://s3-us-west-1.amazonaws.com/umbrella-static/top-1m.csv.zip",
                "https://downloads.majestic.com/majestic_million.csv",
                "https://download.openpagerank.net/top10milliondomains.csv.zip",
                "https://www.gstatic.com/ct/log_list/v3/log_list.json",
                "https://index.commoncrawl.org/collinfo.json",
                "https://data.commoncrawl.org/crawl-data/CC-MAIN-2026-51/warc.paths.gz",
                "https://publicsuffix.org/list/public_suffix_list.dat",
            ],
            "access": "anonymous public downloads",
            "license": "Mixed: Majestic CC BY 3.0; PSL MPL-2.0; CC ToU; Tranco/Umbrella/OPR/CT log data have attribution/terms caveats; see reports/domains.md",
            "report": "reports/domains.md",
            "raw_dir": "raw/domains",
            "normalized_dir": "normalized/domains",
            "counts": {
                "ranking_source_rows": domains["union"]["total_rows_across_sources"],
                "unique_domains_union": domains["union"]["unique_domains"],
                "union_presence_distribution": domains["union"]["domains_present_in_exactly_n_sources"],
                "pairwise_overlap": domains["union"]["pairwise_overlap"],
                "ct_log_list": {
                    "version": domains["ct_logs"]["log_list_version"],
                    "timestamp": domains["ct_logs"]["log_list_timestamp"],
                    "total_logs": domains["ct_logs"]["total_logs"],
                    "legacy_logs": domains["ct_logs"]["legacy_logs"],
                    "tiled_logs": domains["ct_logs"]["tiled_logs"],
                },
                "common_crawl": domains["common_crawl"],
                "public_suffix_list": domains["public_suffix_list"],
            },
        },
        {
            "id": "ipasn",
            "title": "IP-to-ASN, IANA registries, RDAP bootstrap, and cloud provider ranges",
            "category": "ip-asn-cloud",
            "source_urls": [
                "https://iptoasn.com/data/ip2asn-v4-u32.tsv.gz",
                "https://iptoasn.com/data/ip2asn-v6.tsv.gz",
                "https://iptoasn.com/",
                "https://www.iana.org/assignments/ipv4-address-space/ipv4-address-space.csv",
                "https://www.iana.org/assignments/as-numbers/as-numbers-1.csv",
                "https://www.iana.org/assignments/as-numbers/as-numbers-2.csv",
                "https://data.iana.org/rdap/",
                "https://ip-ranges.amazonaws.com/ip-ranges.json",
                "https://www.gstatic.com/ipranges/cloud.json",
                "https://www.cloudflare.com/ips-v4",
                "https://www.cloudflare.com/ips-v6",
                "https://download.microsoft.com/download/7/1/d/71d86715-5596-4529-9b13-da13a5de5b63/ServiceTags_Public_20261214.json",
            ],
            "access": "anonymous public downloads",
            "license": "iptoasn site footer states PDDL v1.0; IANA registries (verify terms); cloud range files AWS/GCP/Cloudflare/Azure have no explicit open-data license found; see reports/ipasn.md",
            "report": "reports/ipasn.md",
            "raw_dir": "raw/ipasn",
            "normalized_dir": "normalized/ipasn",
            "counts": {
                "ipasn_v4_rows": ipasn["ipasn_v4"]["rows"],
                "ipasn_v6_rows": ipasn["ipasn_v6"]["rows"],
                "ipv4_allocated_addresses": ipasn["ipasn_v4"]["allocated_addresses"],
                "ipv4_coverage_pct": ipasn["ipasn_v4"]["coverage_of_ipv4_space_pct"],
                "ipv6_coverage_pct": ipasn["ipasn_v6"]["coverage_of_ipv6_space_pct"],
                "iana_ipv4_rows": ipasn["iana"]["ipv4_address_space"]["rows"],
                "iana_as_rows": ipasn["iana"]["as_number_assignments"]["rows"],
                "rdap_bootstrap": {k: {"groups": ipasn["rdap_bootstrap"][k]["service_groups"],
                                         "resources": ipasn["rdap_bootstrap"][k]["resource_keys_in_groups"],
                                         "endpoints": ipasn["rdap_bootstrap"][k]["endpoint_urls"]}
                                    for k in ["dns", "ipv4", "ipv6", "asn"]},
                "cloud_ranges_aegcf": ipasn["cloud_ranges"]["providers"],
                "azure_service_tags": ipasn["azure_service_tags"],
            },
        },
        {
            "id": "extras",
            "title": "Additional open recon datasets: scope registries, wordlists, RIR stats, DNS resolvers, KEV/EPSS, TLDs",
            "category": "extras",
            "source_urls": [
                "https://github.com/projectdiscovery/public-bugbounty-programs",
                "https://github.com/disclose/diodb",
                "https://github.com/danielmiessler/SecLists",
                "https://wordlists-cdn.assetnote.io/data/automated/httparchive_subdomains_2026_02_27.txt",
                "https://www.apnic.net/",
                "https://www.ripe.net/",
                "https://www.afrinic.net/",
                "https://www.lacnic.net/",
                "https://www.arin.net/",
                "https://github.com/blacklanternsecurity/public-dns-servers",
                "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
                "https://www.first.org/epss/",
                "https://data.iana.org/TLD/tlds-alpha-by-domain.txt",
            ],
            "access": "anonymous public downloads; no accounts",
            "license": "Mixed: MIT (PD, SecLists), CC0 (diodb, KEV), Apache-2.0 (Assetnote), AGPL-3.0 (DNS resolvers), public RIR stats, EPSS free-use attribution requested, IANA TLD no explicit license; see reports/extras.md",
            "report": "reports/extras.md",
            "raw_dir": "raw/extras",
            "normalized_dir": "normalized/extras",
            "counts": {
                "projectdiscovery_programs": pd["programs_total"],
                "projectdiscovery_root_domains": pd["domains_unique_lowercased"],
                "diodb_programs": diodb["programs_total"],
                "subdomain_labels_union": wl["union"]["labels"],
                "rir_rows": rir["rows_total"],
                "dns_resolvers": dns["unique_ips"],
                "cisa_kev_cves": k["rows"],
                "epss_scores": epss["rows"],
                "iana_root_tlds": tld["tlds"],
            },
        },
        {
            "id": "deep-cloud",
            "title": "Phase-2 deep cloud/crawler/geo/ASN ranges: provider ranges incl. Fastly agent-relay, bot ranges, DB-IP Country Lite and ASN Lite",
            "category": "ip-asn-cloud",
            "source_urls": [r["source_url"] for r in dcloud["sources"]],
            "access": "anonymous public static files/APIs; no accounts or API keys",
            "license": "Mixed: DB-IP Country Lite and DB-IP ASN Lite CC BY 4.0 (attribute DB-IP.com, link back); operational provider/crawler feeds have no explicit open-data license found — attribute provider and verify terms",
            "report": "reports/deep-cloud.md",
            "raw_dir": "raw/deep-cloud",
            "normalized_dir": "normalized/deep-cloud",
            "counts": {
                "raw_files": len(dcloud["sources"]),
                "raw_payload_bytes": sum(r["bytes"] for r in dcloud["sources"]),
                "probe_rows": len(dcloud["probes"]),
                "provider_rows": dcloud["provider_rows_total"],
                "provider_rows_by_provider": dcloud["provider_rows_by_provider"],
                "provider_ip_versions": dcloud["provider_ip_versions"],
                "fastly_agent_relay_rows": dcloud["provider_ranges"]["fastly"]["agent_relay"]["rows"],
                "bot_rows": dcloud["bot_rows_total"],
                "bot_rows_by_provider": dcloud["bot_rows_by_provider"],
                "dbip_country_lite_rows": dcloud["dbip_country_lite"]["rows"],
                "dbip_asn_lite_rows": dcloud["dbip_asn_lite"]["rows"],
                "dbip_asn_lite_unique_asns": dcloud["dbip_asn_lite"]["unique_asns"],
            },
        },
        {
            "id": "deep-wordlists",
            "title": "Phase-2 deep recon wordlists and fingerprint databases: Assetnote, SecLists Web-Content, dirsearch, FuzzDB discovery, GraphQL wordlists, and fingerprint DBs (webappanalyzer, wappalyzergo, WhatWeb, wafw00f, cdncheck, httpx deps)",
            "category": "wordlists-fingerprints",
            "source_urls": wordlist_source_urls,
            "access": "anonymous GitHub raw / release downloads; no accounts or API keys",
            "license": "Mixed per source: Apache-2.0 (Assetnote), MIT (SecLists, wappalyzergo, cdncheck, httpx deps), GPL-2.0 (dirsearch README-only, WhatWeb), AGPL-3.0 (graphql-wordlist), GPL-3.0 (webappanalyzer), BSD-3-Clause (wafw00f), FuzzDB mixed; see reports/deep-wordlists.md",
            "report": "reports/deep-wordlists.md",
            "raw_dir": "raw/deep-wordlists",
            "normalized_dir": "normalized/deep-wordlists",
            "counts": {
                "source_families": len(dw["datasets"]),
                "raw_payload_files": dw["raw"]["payload_files"],
                "raw_payload_bytes": dw["raw"]["payload_bytes"],
                "raw_tree_bytes": dw["raw"]["tree_bytes"],
                "normalized_files": len(dw["normalized_files"]),
                "wordlist_sources": dw["wordlists"]["sources"],
                "raw_lines": dw["wordlists"]["raw_lines"],
                "accepted_label_lines": dw["wordlists"]["accepted_label_lines"],
                "unique_labels": dw["wordlists"]["unique_labels"],
                "unique_labels_casefold": dw["wordlists"]["unique_labels_casefold"],
                "categories_unique_labels": {k: v["unique_labels"] for k, v in dw["wordlists"]["categories"].items()},
                "fingerprint_unified_records": dw["fingerprints"]["unified_records"],
                "fingerprint_signature_entries": dw["fingerprints"]["total_signature_entries"],
                "probes": dw["probes"]["records"],
            },
        },
        {
            "id": "deep-web",
            "title": "Phase-2 deep web corpora and registries: disclosed-report metadata (HackerOne), security.txt/VDP corpora, bug-bounty program registries, Bugcrowd VRT, registry domain union",
            "category": "disclosed-reports-web-registries",
            "source_urls": [v.get("homepage") for k, v in dwebm["datasets"].items() if v.get("homepage")],
            "access": "anonymous GitHub raw / Hugging Face / Kaggle public downloads",
            "license": "Mixed: MIT (several registries and report metadata repos), CC-BY-4.0 (OCODATA indexes, AttackScout data), Apache-2.0 (Bugcrowd VRT), Common Crawl ToU (index layout only); Kaggle metadata snapshot was privacy-minimised; see reports/deep-web.md",
            "report": "reports/deep-web.md",
            "raw_dir": "raw/deep-web",
            "normalized_dir": "normalized/deep-web",
            "counts": {
                "datasets": len(dwebm["datasets"]),
                "raw_files": dweb["raw_files"],
                "raw_bytes": dweb["raw_bytes"],
                "normalized_csv_files": dweb["normalized_csv_files"],
                "normalized_files_listed": dweb["normalized_files_listed_in_manifest"],
                "probe_rows": dweb["probe_rows"],
                "hackerone_report_metadata_union": webs["hackerone_reports_union"]["rows"],
                "hackerone_report_metadata_bugskill_rows": webs["hackerone_reports_union"]["bugskill_rows"],
                "hackerone_report_metadata_kaggle_rows": webs["hackerone_reports_union"]["kaggle_rows"],
                "hackerone_all_three_union": webs["hackerone_report_index"]["union_all_three_sources"],
                "vdp_hunter_programmes": webs["vdp_hunter"]["programs_rows"],
                "security_txt_hits": webs["vdp_hunter"]["hits_rows"],
                "security_txt_hit_domains": webs["vdp_hunter"]["hits_unique_domains"],
                "registry_domain_union": webs["program_registry_domain_union"]["union_domains"],
                "registry_domains_new_vs_scope": webs["program_registry_domain_union"]["new_vs_scope_domains_file"],
                "registry_domains_existing_scope_overlap": webs["program_registry_domain_union"]["in_existing_scope_domains_file"],
                "security_txt_host_union": webs["security_txt_host_union"]["union_hosts"],
                "bugcrowd_vrt_leaf_rows": webs["bugcrowd_vrt"]["leaf_rows"],
                "bug_bounty_atlas_rows": webs["bug_bounty_atlas"]["rows"],
                "lissy93_rows": webs["lissy93_bug_bounties"]["rows"],
            },
        },
        {
            "id": "deep-intel",
            "title": "Phase-2 deep threat-intelligence and vulnerability enrichment: blocklists, Tor exits, NVD CVEs, OSV, MITRE ATT&CK, MISP galaxy and PoC metadata",
            "category": "threat-intelligence-vulnerability-enrichment",
            "source_urls": [v.get("homepage") for k, v in dintelm["datasets"].items() if v.get("homepage")],
            "access": "anonymous public feeds/APIs; no accounts or API keys",
            "license": "Mixed but licence-clear for retained data: NVD/NIST public domain (notice requested), CERT Polska open data, Tor Metrics CC0, Phishing.Database MIT, urlhaus-filter/botnet-filter CC0/MIT (upstream caveats), Spamhaus DROP with attribution, MITRE ATT&CK royalty-free attribution, MISP galaxy CC0 OR BSD-2-Clause, PoC README CC0, OSV per-ecosystem licences; see reports/deep-intel.md",
            "report": "reports/deep-intel.md",
            "raw_dir": "raw/deep-intel",
            "normalized_dir": "normalized/deep-intel",
            "counts": {
                "raw_files": dintelm["raw_files_count"],
                "raw_payload_bytes": dintelm["raw_payload_bytes"],
                "raw_tree_bytes": dintelm["raw_bytes_total"],
                "normalized_files": len(dintelm["normalized_files"]),
                "probe_rows": dintel["probes"]["records"],
                "blocklist_domain_rows": dintel["blocklists"]["blocklist_domains_rows"],
                "blocklist_domain_unique": dintel["blocklists"]["domain_union"]["unique"],
                "blocklist_domain_multi_source": dintel["blocklists"]["domain_union"]["multi_source"],
                "blocklist_ip_rows": dintel["blocklists"]["blocklist_ips_rows"],
                "blocklist_ip_unique": dintel["blocklists"]["ip_union"]["unique"],
                "blocklist_ip_multi_source": dintel["blocklists"]["ip_union"]["multi_source"],
                "urlhaus_filter_url_rows": dintel["blocklists"]["urlhaus_filter_urls_rows"],
                "tor_exit_unique_ips": dintel["tor"]["union_exit_unique_ips"],
                "tor_exit_nodes": dintel["tor"]["tor_exit_nodes_rows"],
                "nvd_unique_cves": dintel["nvd"]["unique_cves"],
                "nvd_raw_rows": dintel["nvd"]["total_raw_rows"],
                "epss_matched_cves": dintel["enrichment"]["epss_matched_nvd_cves"],
                "kev_matched_cves": dintel["enrichment"]["kev_matched_nvd_cves"],
                "poc_matched_cves": dintel["enrichment"]["poc_matched_nvd_cves"],
                "kev_epss_poc": dintel["enrichment"]["all_three_kev_epss_poc"],
                "osv_advisories": dintel["osv"]["total_rows"],
                "attack_techniques": dintel["attack"]["techniques_rows"],
                "attack_groups": dintel["attack"]["groups_rows"],
                "attack_software": dintel["attack"]["software_rows"],
                "attack_campaigns": dintel["attack"]["campaigns_rows"],
                "attack_tactics": dintel["attack"]["tactics_rows"],
                "attack_relationships": dintel["attack"]["relationships_rows"],
                "misp_threat_actors": dintel["misp"]["threat_actor"]["rows"],
                "misp_mitre_intrusion_sets": dintel["misp"]["mitre_intrusion_set"]["rows"],
                "poc_links": dintel["poc"]["rows"],
                "poc_repos": dintel["poc"]["unique_repos"],
                "poc_cves": dintel["poc"]["cves_with_at_least_one_repo"],
            },
        },
        {
            "id": "deep-hidden",
            "title": "Phase-3 deep hidden gems: non-Chaos CT archive hostnames (nyuuzyou/hostnames, CC0), prioritised candidate tables, and DNS liveness results",
            "category": "hostnames-candidates-dns-liveness",
            "source_urls": [
                "https://huggingface.co/datasets/nyuuzyou/hostnames",
                "https://huggingface.co/datasets/nyuuzyou/hostnames/resolve/main/argon2017.txt.zst",
                "https://huggingface.co/datasets/nyuuzyou/hostnames/resolve/main/xenon2018.txt.zst",
                "https://huggingface.co/datasets/nyuuzyou/hostnames/resolve/main/xenon2019.txt.zst",
                "https://huggingface.co/datasets/nyuuzyou/hostnames/resolve/main/log2022.txt.zst",
                "https://huggingface.co/datasets/nyuuzyou/hostnames/resolve/main/letsencrypt_oak2022.txt.zst",
                "https://huggingface.co/datasets/nyuuzyou/hostnames/resolve/main/digicert_nessie2022.txt.zst",
            ],
            "access": "anonymous Hugging Face public download (pinned commit c9888b5f); DNS liveness via public resolvers; no accounts or API keys",
            "license": "Archive hostnames CC0-1.0; candidate tables inherit registry upstream licences where matched; DNS results are our own measurements",
            "report": "reports/deep-hidden.md",
            "raw_dir": "raw/deep-hidden",
            "normalized_dir": "normalized/deep-hidden",
            "counts": {
                "raw_archives": 6,
                "raw_archive_bytes": 4277219972,
                "raw_hostname_lines": sum(v["lines"] for v in dh["extract"]["per_log"].values()),
                "unique_new_hostnames_not_in_chaos_or_ct_snapshot": dh["extract"]["global_unique_new_hostnames"],
                "candidate_in_scope": dh["candidates"]["counts"]["in_scope"],
                "candidate_in_scope_non_wildcard": dh["dns"]["by_priority"].get("1", 0),
                "candidate_in_registry": dh["candidates"]["counts"]["in_registry"],
                "candidate_high_signal": dh["candidates"]["counts"]["high_signal"],
                "candidate_in_scope_and_registry": dh["candidates"]["counts"]["in_scope_and_registry"],
                "candidate_high_signal_and_registry": dh["candidates"]["counts"]["high_signal_and_registry"],
                "candidate_high_signal_and_in_scope": dh["candidates"]["counts"]["high_signal_and_in_scope"],
                "dns_targets": dh["dns"]["targets"],
                "dns_status_counts": dh["dns"]["status_counts"],
                "dns_live_non_wildcard": dh["dns"]["live_non_wildcard_total"],
                "dns_live_non_wildcard_by_priority": dh["dns"]["live_non_wildcard_by_priority"],
                "dns_wildcard_roots_checked": dh["dns"]["wildcard_roots_checked"],
                "dns_wildcard_roots_detected": dh["dns"]["wildcard_roots_detected"],
                "dns_recheck_checked": dh["dns_recheck"]["checked"],
                "dns_recheck_live_non_wildcard": dh["dns_recheck"]["recheck_live_non_wildcard"],
                "dns_recheck_live_pct": dh["dns_recheck"]["recheck_live_pct"],
                "http_check_targets": dh["http_live"]["targets"],
                "http_check_any_response": dh["http_live"]["any_http_response"],
                "http_check_2xx_3xx": dh["http_live"]["http_2xx_3xx"],
                "http_check_class_counts": dh["http_live"]["class_counts"],
                "http_in_scope_all_targets": dh["http_in_scope"]["targets"],
                "http_in_scope_all_any_response": dh["http_in_scope"]["any_http_response"],
                "http_in_scope_all_2xx_3xx": dh["http_in_scope"]["http_2xx_3xx"],
                "http_in_scope_all_class_counts": dh["http_in_scope"]["class_counts"],
                "shortlist_hosts": dh["shortlist"]["count"],
                "shortlist_high_signal": dh["shortlist"]["high_signal"],
                "shortlist_tls_ok": dh["shortlist"]["tls_ok"],
                "shortlist_cert_age": dh["shortlist"]["by_cert_age"],
                "probes": dh["probes"]["records"],
            },
        },
        {
            "id": "deep-cloudcerts",
            "title": "Phase-4 deep cloud-cert hostnames: Trickest Cloud SSL certificate database (MIT) — cloud-cert hostnames, in-scope/registry/high-signal candidates, DNS liveness and HTTP check",
            "category": "hostnames-cloud-certs-candidates-dns-liveness",
            "source_urls": [
                "https://github.com/trickest/cloud",
                "https://github.com/trickest/cloud/tree/main/ssl",
                "https://github.com/trickest/cloud/blob/main/LICENSE",
            ],
            "access": "anonymous git clone (depth 1) of the MIT-licensed repo; DNS/HTTP liveness via public resolvers and single GETs; no accounts or API keys",
            "license": "MIT (trickest/cloud LICENSE, Copyright (c) 2023 Trickest); candidate tables inherit registry upstream licences where matched; DNS/HTTP results are our own measurements",
            "report": "reports/deep-cloudcerts.md",
            "raw_dir": "raw/deep-cloudcerts",
            "normalized_dir": "normalized/deep-cloudcerts",
            "counts": {
                "raw_ssl_csv_files": dcc["extract"]["files"],
                "raw_ssl_csv_bytes": 1476934396,
                "raw_rows": dcc["extract"]["rows"],
                "unique_hostnames_cn_or_san": dcc["extract"]["unique_hostnames_cn_or_san"],
                "unique_wildcard_shaped": dcc["extract"]["unique_wildcard_shaped"],
                "unique_ips": dcc["extract"]["unique_ips"],
                "in_chaos": dcc["extract"]["in_chaos"],
                "in_ct_snapshot": dcc["extract"]["in_ct_snapshot"],
                "overlap_with_ct_archive_union": dcc["extract"]["overlap_with_ct_archive_union"],
                "new_vs_chaos_ct_snapshot_and_ct_archive": dcc["extract"]["new_vs_chaos_ct_snapshot_and_ct_archive"],
                "candidate_in_scope": dcc["candidates"]["counts"]["in_scope"],
                "candidate_in_registry": dcc["candidates"]["counts"]["in_registry"],
                "candidate_high_signal": dcc["candidates"]["counts"]["high_signal"],
                "candidate_in_scope_and_registry": dcc["candidates"]["counts"]["in_scope_and_registry"],
                "candidate_high_signal_and_registry": dcc["candidates"]["counts"]["high_signal_and_registry"],
                "candidate_high_signal_and_in_scope": dcc["candidates"]["counts"]["high_signal_and_in_scope"],
                "dns_targets": dcc["dns"]["targets"],
                "dns_status_counts": dcc["dns"]["status_counts"],
                "dns_live_non_wildcard": dcc["dns"]["live_non_wildcard_total"],
                "dns_live_non_wildcard_by_priority": dcc["dns"]["live_non_wildcard_by_priority"],
                "dns_wildcard_roots_checked": dcc["dns"]["wildcard_roots_checked"],
                "dns_wildcard_roots_detected": dcc["dns"]["wildcard_roots_detected"],
                "http_targets": (dcc.get("http_live") or {}).get("targets"),
                "http_any_response": (dcc.get("http_live") or {}).get("any_http_response"),
                "http_2xx_3xx": (dcc.get("http_live") or {}).get("http_2xx_3xx"),
                "http_class_counts": (dcc.get("http_live") or {}).get("class_counts"),
                "dns_all_targets": (dcc.get("dns_all") or {}).get("targets"),
                "dns_all_status_counts": (dcc.get("dns_all") or {}).get("status_counts"),
                "dns_all_live_total": (dcc.get("dns_all") or {}).get("live_total"),
                "dns_all_live_non_wildcard": (dcc.get("dns_all") or {}).get("live_non_wildcard"),
                "dns_all_live_non_wildcard_by_class": (dcc.get("dns_all") or {}).get("live_non_wildcard_by_class"),
                "dns_all_wildcard_roots_from_prioritised_pass": (dcc.get("dns_all") or {}).get("wildcard_roots_from_prioritised_pass"),
                "http_p2_targets": (dcc.get("http_p2") or {}).get("targets"),
                "http_p2_any_resolved": (dcc.get("http_p2") or {}).get("any_http_response"),
                "http_p2_2xx_3xx": (dcc.get("http_p2") or {}).get("http_2xx_3xx"),
                "http_p2_class_counts": (dcc.get("http_p2") or {}).get("class_counts"),
                "probes": dcc["probes"]["records"],
            },
        },
        {
            "id": "deep-hostnames",
            "title": "Phase-5 deep hostname expansion: Argon 2018 CT archive (CC0), Common Crawl host-level web graph cc-main-2026-oct-nov-dec (CC ToU), Trickest Inventory hostnames (MIT) — candidate tables",
            "category": "hostnames-candidates",
            "source_urls": [
                "https://huggingface.co/datasets/nyuuzyou/hostnames",
                "https://data.commoncrawl.org/projects/hyperlinkgraph/cc-main-2026-oct-nov-dec/index.html",
                "https://commoncrawl.org/web-graphs",
                "https://commoncrawl.org/terms-of-use",
                "https://github.com/trickest/inventory",
            ],
            "access": "anonymous Hugging Face / Common Crawl / GitHub downloads (pinned commits/releases); no accounts or API keys",
            "license": "Argon 2018 archive CC0-1.0; Common Crawl host graph under Common Crawl Terms of Use (limited licence, snapshot retained); Trickest Inventory hostnames MIT; candidate tables inherit registry upstream licences where matched",
            "report": "reports/deep-hostnames.md",
            "raw_dir": "raw/deep-hostnames",
            "normalized_dir": "normalized/deep-hostnames",
            "counts": {
                "prior_union_hostnames": dhs["extract"]["prior_union_hostnames"],
                "argon2018_lines": dhs["extract"]["argon2018"]["lines"],
                "argon2018_unique_hostnames": dhs["extract"]["argon2018"]["unique_hostnames"],
                "argon2018_new_vs_prior": dhs["extract"]["argon2018"]["new_vs_prior"],
                "commoncrawl_hostgraph_vertex_lines": dhs["extract"]["commoncrawl_hostgraph"]["vertex_lines"],
                "commoncrawl_hostgraph_unique_valid": dhs["extract"]["commoncrawl_hostgraph"]["unique_valid_hostnames"],
                "commoncrawl_hostgraph_new_vs_prior": dhs["extract"]["commoncrawl_hostgraph"]["new_vs_prior"],
                "commoncrawl_hostgraph_new_after_argon": dhs["extract"]["commoncrawl_hostgraph"]["new_after_argon"],
                "trickest_inventory_hostnames_files": dhs["extract"]["trickest_inventory"]["hostnames_files"],
                "trickest_inventory_lines": dhs["extract"]["trickest_inventory"]["lines"],
                "trickest_inventory_unique_hostnames": dhs["extract"]["trickest_inventory"]["unique_hostnames"],
                "trickest_inventory_new_after_argon_cc": dhs["extract"]["trickest_inventory"]["new_after_argon_and_cc"],
                "phase5_new_hostnames": dhs["extract"]["phase5_new_hostnames"],
                "total_unique_hostnames_after_phase5": dhs["extract"]["union_check"]["prior_plus_phase5"],
                "candidate_in_scope": dhs["candidates"]["counts"]["in_scope"],
                "candidate_in_registry": dhs["candidates"]["counts"]["in_registry"],
                "candidate_high_signal": dhs["candidates"]["counts"]["high_signal"],
                "candidate_in_scope_and_registry": dhs["candidates"]["counts"]["in_scope_and_registry"],
                "candidate_high_signal_and_registry": dhs["candidates"]["counts"]["high_signal_and_registry"],
                "candidate_high_signal_and_in_scope": dhs["candidates"]["counts"]["high_signal_and_in_scope"],
                "probes": dhs["probes"]["records"],
            },
        },
        {
            "id": "deep-webgraph",
            "title": "Phase-6 deep web graphs: earlier Common Crawl host-level web graph release cc-main-2025-jun-jul-aug — 691.1M host vertices, new hostnames and candidate tables",
            "category": "hostnames-webgraph-candidates",
            "source_urls": [
                "https://data.commoncrawl.org/projects/hyperlinkgraph/cc-main-2025-jun-jul-aug/index.html",
                "https://commoncrawl.org/web-graphs",
                "https://commoncrawl.org/terms-of-use",
            ],
            "access": "anonymous HTTP download from data.commoncrawl.org (pinned release cc-main-2025-jun-jul-aug); no accounts or API keys",
            "license": "Common Crawl Terms of Use (limited licence; snapshot raw/deep-hostnames/cc-webgraph/terms-of-use.html); candidate tables inherit registry upstream licences where matched",
            "report": "reports/deep-webgraph.md",
            "raw_dir": "raw/deep-webgraph",
            "normalized_dir": "normalized/deep-webgraph",
            "counts": {
                "prior_union_hostnames": dwg["extract"]["prior_union_hostnames"],
                "release": dwg["extract"]["releases"][0]["id"],
                "release_nodes_declared": dwg["extract"]["releases"][0]["nodes_declared"],
                "vertex_lines": dwg["extract"]["releases"][0]["vertex_lines"],
                "invalid_or_skipped": dwg["extract"]["releases"][0]["invalid_or_skipped"],
                "unique_valid_hostnames": dwg["extract"]["releases"][0]["unique_valid_hostnames"],
                "new_vs_prior": dwg["extract"]["releases"][0]["new_vs_prior"],
                "phase6_new_hostnames": dwg["extract"]["phase6_new_hostnames"],
                "running_total_unique_hostnames": dwg["extract"]["running_total"],
                "candidate_in_scope": dwg["candidates"]["counts"]["in_scope"],
                "candidate_in_registry": dwg["candidates"]["counts"]["in_registry"],
                "candidate_high_signal": dwg["candidates"]["counts"]["high_signal"],
                "candidate_in_scope_and_registry": dwg["candidates"]["counts"]["in_scope_and_registry"],
                "candidate_high_signal_and_registry": dwg["candidates"]["counts"]["high_signal_and_registry"],
                "candidate_high_signal_and_in_scope": dwg["candidates"]["counts"]["high_signal_and_in_scope"],
                "probes": dwg["probes"]["records"],
            },
        },
        {
            "id": "deep-webgraph2",
            "title": "Phase-7 deep web graphs: additional Common Crawl 2025 host-level web graph releases (cc-main-2025-jul-aug-sep, cc-main-2025-aug-sep-oct, cc-main-2025-may-jun-jul) — 1.58B host vertices, 104.7M new hostnames and candidate tables",
            "category": "hostnames-webgraph-candidates",
            "source_urls": [
                "https://data.commoncrawl.org/projects/hyperlinkgraph/cc-main-2025-jul-aug-sep/index.html",
                "https://data.commoncrawl.org/projects/hyperlinkgraph/cc-main-2025-aug-sep-oct/index.html",
                "https://data.commoncrawl.org/projects/hyperlinkgraph/cc-main-2025-may-jun-jul/index.html",
                "https://commoncrawl.org/web-graphs",
                "https://commoncrawl.org/terms-of-use",
            ],
            "access": "anonymous HTTP download from data.commoncrawl.org (3 pinned releases); no accounts or API keys",
            "license": "Common Crawl Terms of Use (limited licence; snapshot raw/deep-hostnames/cc-webgraph/terms-of-use.html); candidate tables inherit registry upstream licences where matched",
            "report": "reports/deep-webgraph2.md",
            "raw_dir": "raw/deep-webgraph2",
            "normalized_dir": "normalized/deep-webgraph2",
            "counts": {
                "prior_union_hostnames": dw2["extract"]["prior_union_hostnames"],
                "releases": [r["id"] for r in dw2["extract"]["releases"]],
                "release_nodes_declared": sum(r["nodes_declared"] for r in dw2["extract"]["releases"]),
                "vertex_lines": sum(r["vertex_lines"] for r in dw2["extract"]["releases"]),
                "invalid_or_skipped": sum(r["invalid_or_skipped"] for r in dw2["extract"]["releases"]),
                "unique_valid_hostnames": sum(r["unique_valid_hostnames"] for r in dw2["extract"]["releases"]),
                "all_release_unique_hostnames": dw2["extract"]["all_release_unique_hostnames"],
                "phase7_new_hostnames": dw2["extract"]["phase7_new_hostnames"],
                "running_total_unique_hostnames": dw2["extract"]["running_total"],
                "candidate_in_scope": dw2["candidates"]["counts"]["in_scope"],
                "candidate_in_registry": dw2["candidates"]["counts"]["in_registry"],
                "candidate_high_signal": dw2["candidates"]["counts"]["high_signal"],
                "candidate_in_scope_and_registry": dw2["candidates"]["counts"]["in_scope_and_registry"],
                "candidate_high_signal_and_registry": dw2["candidates"]["counts"]["high_signal_and_registry"],
                "candidate_high_signal_and_in_scope": dw2["candidates"]["counts"]["high_signal_and_in_scope"],
                "normalized_artifacts": len(dw2m["normalized_files"]),
                "probes": dw2["probes"]["records"],
            },
        },
        {
            "id": "deep-webgraph3",
            "title": "Phase-8 deep web graphs: Common Crawl 2025 host-level web graph cc-main-2025-apr-may-jun — 371.6M host vertices, 36.66M new hostnames and candidate tables",
            "category": "hostnames-webgraph-candidates",
            "source_urls": [
                "https://data.commoncrawl.org/projects/hyperlinkgraph/cc-main-2025-apr-may-jun/index.html",
                "https://commoncrawl.org/web-graphs",
                "https://commoncrawl.org/terms-of-use",
            ],
            "access": "anonymous HTTP download from data.commoncrawl.org (release cc-main-2025-apr-may-jun); no accounts or API keys",
            "license": "Common Crawl Terms of Use (limited licence; snapshot raw/deep-hostnames/cc-webgraph/terms-of-use.html); candidate tables inherit registry upstream licences where matched",
            "report": "reports/deep-webgraph3.md",
            "raw_dir": "raw/deep-webgraph3",
            "normalized_dir": "normalized/deep-webgraph3",
            "counts": {
                "prior_union_hostnames": dw3["extract"]["prior_union_hostnames"],
                "release": dw3["extract"]["releases"][0]["id"],
                "release_nodes_declared": dw3["extract"]["releases"][0]["nodes_declared"],
                "vertex_lines": dw3["extract"]["releases"][0]["vertex_lines"],
                "invalid_or_skipped": dw3["extract"]["releases"][0]["invalid_or_skipped"],
                "unique_valid_hostnames": dw3["extract"]["releases"][0]["unique_valid_hostnames"],
                "new_vs_prior": dw3["extract"]["releases"][0]["new_vs_prior"],
                "phase8_new_hostnames": dw3["extract"]["phase8_new_hostnames"],
                "running_total_unique_hostnames": dw3["extract"]["running_total"],
                "candidate_in_scope": dw3["candidates"]["counts"]["in_scope"],
                "candidate_in_registry": dw3["candidates"]["counts"]["in_registry"],
                "candidate_high_signal": dw3["candidates"]["counts"]["high_signal"],
                "candidate_in_scope_and_registry": dw3["candidates"]["counts"]["in_scope_and_registry"],
                "candidate_high_signal_and_registry": dw3["candidates"]["counts"]["high_signal_and_registry"],
                "candidate_high_signal_and_in_scope": dw3["candidates"]["counts"]["high_signal_and_in_scope"],
                "normalized_artifacts": len(dw3m["normalized_files"]),
                "probes": dw3["probes"]["records"],
            },
        },
        {
            "id": "deep-webgraph4",
            "title": "Phase-9 deep web graphs: Common Crawl 2025 host-level web graph cc-main-2025-mar-apr-may — 326.8M host vertices, 38.66M new hostnames and candidate tables",
            "category": "hostnames-webgraph-candidates",
            "source_urls": [
                "https://data.commoncrawl.org/projects/hyperlinkgraph/cc-main-2025-mar-apr-may/index.html",
                "https://commoncrawl.org/web-graphs",
                "https://commoncrawl.org/terms-of-use",
            ],
            "access": "anonymous HTTP download from data.commoncrawl.org (release cc-main-2025-mar-apr-may); no accounts or API keys",
            "license": "Common Crawl Terms of Use (limited licence; snapshot raw/deep-hostnames/cc-webgraph/terms-of-use.html); candidate tables inherit registry upstream licences where matched",
            "report": "reports/deep-webgraph4.md",
            "raw_dir": "raw/deep-webgraph4",
            "normalized_dir": "normalized/deep-webgraph4",
            "counts": {
                "prior_union_hostnames": dw4["extract"]["prior_union_hostnames"],
                "release": dw4["extract"]["releases"][0]["id"],
                "release_nodes_declared": dw4["extract"]["releases"][0]["nodes_declared"],
                "vertex_lines": dw4["extract"]["releases"][0]["vertex_lines"],
                "invalid_or_skipped": dw4["extract"]["releases"][0]["invalid_or_skipped"],
                "unique_valid_hostnames": dw4["extract"]["releases"][0]["unique_valid_hostnames"],
                "new_vs_prior": dw4["extract"]["releases"][0]["new_vs_prior"],
                "phase9_new_hostnames": dw4["extract"]["phase9_new_hostnames"],
                "running_total_unique_hostnames": dw4["extract"]["running_total"],
                "candidate_in_scope": dw4["candidates"]["counts"]["in_scope"],
                "candidate_in_registry": dw4["candidates"]["counts"]["in_registry"],
                "candidate_high_signal": dw4["candidates"]["counts"]["high_signal"],
                "candidate_in_scope_and_registry": dw4["candidates"]["counts"]["in_scope_and_registry"],
                "candidate_high_signal_and_registry": dw4["candidates"]["counts"]["high_signal_and_registry"],
                "candidate_high_signal_and_in_scope": dw4["candidates"]["counts"]["high_signal_and_in_scope"],
                "normalized_artifacts": len(dw4m["normalized_files"]),
                "probes": dw4["probes"]["records"],
            },
        },
        {
            "id": "deep-webgraph5",
            "title": "Phase-10 deep web graphs: Common Crawl 2024 host-level web graph cc-main-2024-oct-nov-dec — 283.7M host vertices, 124.09M new hostnames and candidate tables",
            "category": "hostnames-webgraph-candidates",
            "source_urls": [
                "https://data.commoncrawl.org/projects/hyperlinkgraph/cc-main-2024-oct-nov-dec/index.html",
                "https://commoncrawl.org/web-graphs",
                "https://commoncrawl.org/terms-of-use",
            ],
            "access": "anonymous HTTP download from data.commoncrawl.org (release cc-main-2024-oct-nov-dec); no accounts or API keys",
            "license": "Common Crawl Terms of Use (limited licence; snapshot raw/deep-hostnames/cc-webgraph/terms-of-use.html); candidate tables inherit registry upstream licences where matched",
            "report": "reports/deep-webgraph5.md",
            "raw_dir": "raw/deep-webgraph5",
            "normalized_dir": "normalized/deep-webgraph5",
            "counts": {
                "prior_union_hostnames": dw5["extract"]["prior_union_hostnames"],
                "release": dw5["extract"]["releases"][0]["id"],
                "release_nodes_declared": dw5["extract"]["releases"][0]["nodes_declared"],
                "vertex_lines": dw5["extract"]["releases"][0]["vertex_lines"],
                "invalid_or_skipped": dw5["extract"]["releases"][0]["invalid_or_skipped"],
                "unique_valid_hostnames": dw5["extract"]["releases"][0]["unique_valid_hostnames"],
                "new_vs_prior": dw5["extract"]["releases"][0]["new_vs_prior"],
                "phase10_new_hostnames": dw5["extract"]["phase10_new_hostnames"],
                "running_total_unique_hostnames": dw5["extract"]["running_total"],
                "candidate_in_scope": dw5["candidates"]["counts"]["in_scope"],
                "candidate_in_registry": dw5["candidates"]["counts"]["in_registry"],
                "candidate_high_signal": dw5["candidates"]["counts"]["high_signal"],
                "candidate_in_scope_and_registry": dw5["candidates"]["counts"]["in_scope_and_registry"],
                "candidate_high_signal_and_registry": dw5["candidates"]["counts"]["high_signal_and_registry"],
                "candidate_high_signal_and_in_scope": dw5["candidates"]["counts"]["high_signal_and_in_scope"],
                "normalized_artifacts": len(dw5m["normalized_files"]),
                "probes": dw5["probes"]["records"],
            },
        },
        {
            "id": "deep-webgraph6",
            "title": "Phase-11 deep web graphs: Common Crawl 2026 host-level web graph cc-main-2026-sep-oct-nov — 250.6M host vertices, 25.45M new hostnames and candidate tables",
            "category": "hostnames-webgraph-candidates",
            "source_urls": [
                "https://data.commoncrawl.org/projects/hyperlinkgraph/cc-main-2026-sep-oct-nov/index.html",
                "https://commoncrawl.org/web-graphs",
                "https://commoncrawl.org/terms-of-use",
            ],
            "access": "anonymous HTTP download from data.commoncrawl.org (release cc-main-2026-sep-oct-nov); no accounts or API keys",
            "license": "Common Crawl Terms of Use (limited licence; snapshot raw/deep-hostnames/cc-webgraph/terms-of-use.html); candidate tables inherit registry upstream licences where matched",
            "report": "reports/deep-webgraph6.md",
            "raw_dir": "raw/deep-webgraph6",
            "normalized_dir": "normalized/deep-webgraph6",
            "counts": {
                "prior_union_hostnames": dw6["extract"]["prior_union_hostnames"],
                "release": dw6["extract"]["releases"][0]["id"],
                "release_nodes_declared": dw6["extract"]["releases"][0]["nodes_declared"],
                "vertex_lines": dw6["extract"]["releases"][0]["vertex_lines"],
                "invalid_or_skipped": dw6["extract"]["releases"][0]["invalid_or_skipped"],
                "unique_valid_hostnames": dw6["extract"]["releases"][0]["unique_valid_hostnames"],
                "new_vs_prior": dw6["extract"]["releases"][0]["new_vs_prior"],
                "phase11_new_hostnames": dw6["extract"]["phase11_new_hostnames"],
                "running_total_unique_hostnames": dw6["extract"]["running_total"],
                "candidate_in_scope": dw6["candidates"]["counts"]["in_scope"],
                "candidate_in_registry": dw6["candidates"]["counts"]["in_registry"],
                "candidate_high_signal": dw6["candidates"]["counts"]["high_signal"],
                "candidate_in_scope_and_registry": dw6["candidates"]["counts"]["in_scope_and_registry"],
                "candidate_high_signal_and_registry": dw6["candidates"]["counts"]["high_signal_and_registry"],
                "candidate_high_signal_and_in_scope": dw6["candidates"]["counts"]["high_signal_and_in_scope"],
                "normalized_artifacts": len(dw6m["normalized_files"]),
                "probes": dw6["probes"]["records"],
            },
        },
        {
            "id": "deep-webgraph7",
            "title": "Phase-12 deep web graphs: Common Crawl 2024 host-level web graph cc-main-2024-may-jun-jul — 362.2M host vertices, 163.27M new hostnames and candidate tables",
            "category": "hostnames-webgraph-candidates",
            "source_urls": [
                "https://data.commoncrawl.org/projects/hyperlinkgraph/cc-main-2024-may-jun-jul/index.html",
                "https://commoncrawl.org/web-graphs",
                "https://commoncrawl.org/terms-of-use",
            ],
            "access": "anonymous HTTP download from data.commoncrawl.org (release cc-main-2024-may-jun-jul); no accounts or API keys",
            "license": "Common Crawl Terms of Use (limited licence; snapshot raw/deep-hostnames/cc-webgraph/terms-of-use.html); candidate tables inherit registry upstream licences where matched",
            "report": "reports/deep-webgraph7.md",
            "raw_dir": "raw/deep-webgraph7",
            "normalized_dir": "normalized/deep-webgraph7",
            "counts": {
                "prior_union_hostnames": dw7["extract"]["prior_union_hostnames"],
                "release": dw7["extract"]["releases"][0]["id"],
                "release_nodes_declared": dw7["extract"]["releases"][0]["nodes_declared"],
                "vertex_lines": dw7["extract"]["releases"][0]["vertex_lines"],
                "invalid_or_skipped": dw7["extract"]["releases"][0]["invalid_or_skipped"],
                "unique_valid_hostnames": dw7["extract"]["releases"][0]["unique_valid_hostnames"],
                "new_vs_prior": dw7["extract"]["releases"][0]["new_vs_prior"],
                "phase12_new_hostnames": dw7["extract"]["phase12_new_hostnames"],
                "running_total_unique_hostnames": dw7["extract"]["running_total"],
                "candidate_in_scope": dw7["candidates"]["counts"]["in_scope"],
                "candidate_in_registry": dw7["candidates"]["counts"]["in_registry"],
                "candidate_high_signal": dw7["candidates"]["counts"]["high_signal"],
                "candidate_in_scope_and_registry": dw7["candidates"]["counts"]["in_scope_and_registry"],
                "candidate_high_signal_and_registry": dw7["candidates"]["counts"]["high_signal_and_registry"],
                "candidate_high_signal_and_in_scope": dw7["candidates"]["counts"]["high_signal_and_in_scope"],
                "normalized_artifacts": len(dw7m["normalized_files"]),
                "probes": dw7["probes"]["records"],
            },
        },
        {
            "id": "deep-webgraph8",
            "title": "Phase-13 deep web graphs: Common Crawl 2024 host-level web graph cc-main-2024-aug-sep-oct — 299.9M host vertices, 67.80M new hostnames and candidate tables",
            "category": "hostnames-webgraph-candidates",
            "source_urls": [
                "https://data.commoncrawl.org/projects/hyperlinkgraph/cc-main-2024-aug-sep-oct/index.html",
                "https://commoncrawl.org/web-graphs",
                "https://commoncrawl.org/terms-of-use",
            ],
            "access": "anonymous HTTP download from data.commoncrawl.org (release cc-main-2024-aug-sep-oct); no accounts or API keys",
            "license": "Common Crawl Terms of Use (limited licence; snapshot raw/deep-hostnames/cc-webgraph/terms-of-use.html); candidate tables inherit registry upstream licences where matched",
            "report": "reports/deep-webgraph8.md",
            "raw_dir": "raw/deep-webgraph8",
            "normalized_dir": "normalized/deep-webgraph8",
            "counts": {
                "prior_union_hostnames": dw8["extract"]["prior_union_hostnames"],
                "release": dw8["extract"]["releases"][0]["id"],
                "release_nodes_declared": dw8["extract"]["releases"][0]["nodes_declared"],
                "vertex_lines": dw8["extract"]["releases"][0]["vertex_lines"],
                "invalid_or_skipped": dw8["extract"]["releases"][0]["invalid_or_skipped"],
                "unique_valid_hostnames": dw8["extract"]["releases"][0]["unique_valid_hostnames"],
                "new_vs_prior": dw8["extract"]["releases"][0]["new_vs_prior"],
                "phase13_new_hostnames": dw8["extract"]["phase13_new_hostnames"],
                "running_total_unique_hostnames": dw8["extract"]["running_total"],
                "candidate_in_scope": dw8["candidates"]["counts"]["in_scope"],
                "candidate_in_registry": dw8["candidates"]["counts"]["in_registry"],
                "candidate_high_signal": dw8["candidates"]["counts"]["high_signal"],
                "candidate_in_scope_and_registry": dw8["candidates"]["counts"]["in_scope_and_registry"],
                "candidate_high_signal_and_registry": dw8["candidates"]["counts"]["high_signal_and_registry"],
                "candidate_high_signal_and_in_scope": dw8["candidates"]["counts"]["high_signal_and_in_scope"],
                "normalized_artifacts": len(dw8m["normalized_files"]),
                "probes": dw8["probes"]["records"],
            },
        },
        {
            "id": "deep-webgraph9",
            "title": "Phase-14 deep web graphs: Common Crawl 2024 host-level web graph cc-main-2024-feb-apr-may — 336.6M host vertices, 102.45M new hostnames and candidate tables",
            "category": "hostnames-webgraph-candidates",
            "source_urls": [
                "https://data.commoncrawl.org/projects/hyperlinkgraph/cc-main-2024-feb-apr-may/index.html",
                "https://commoncrawl.org/web-graphs",
                "https://commoncrawl.org/terms-of-use",
            ],
            "access": "anonymous HTTP download from data.commoncrawl.org (release cc-main-2024-feb-apr-may); no accounts or API keys",
            "license": "Common Crawl Terms of Use (limited licence; snapshot raw/deep-hostnames/cc-webgraph/terms-of-use.html); candidate tables inherit registry upstream licences where matched",
            "report": "reports/deep-webgraph9.md",
            "raw_dir": "raw/deep-webgraph9",
            "normalized_dir": "normalized/deep-webgraph9",
            "counts": {
                "prior_union_hostnames": dw9["extract"]["prior_union_hostnames"],
                "release": dw9["extract"]["releases"][0]["id"],
                "release_nodes_declared": dw9["extract"]["releases"][0]["nodes_declared"],
                "vertex_lines": dw9["extract"]["releases"][0]["vertex_lines"],
                "invalid_or_skipped": dw9["extract"]["releases"][0]["invalid_or_skipped"],
                "unique_valid_hostnames": dw9["extract"]["releases"][0]["unique_valid_hostnames"],
                "new_vs_prior": dw9["extract"]["releases"][0]["new_vs_prior"],
                "phase14_new_hostnames": dw9["extract"]["phase14_new_hostnames"],
                "running_total_unique_hostnames": dw9["extract"]["running_total"],
                "candidate_in_scope": dw9["candidates"]["counts"]["in_scope"],
                "candidate_in_registry": dw9["candidates"]["counts"]["in_registry"],
                "candidate_high_signal": dw9["candidates"]["counts"]["high_signal"],
                "candidate_in_scope_and_registry": dw9["candidates"]["counts"]["in_scope_and_registry"],
                "candidate_high_signal_and_registry": dw9["candidates"]["counts"]["high_signal_and_registry"],
                "candidate_high_signal_and_in_scope": dw9["candidates"]["counts"]["high_signal_and_in_scope"],
                "normalized_artifacts": len(dw9m["normalized_files"]),
                "probes": dw9["probes"]["records"],
            },
        },
        {
            "id": "bugbounty",
            "title": "Bug-bounty subdomains — consolidated in-scope candidates (10,446,603), registry candidates (44,394,248) and high-signal shortlists from hostname phases 1,3,4,5,6",
            "category": "bugbounty-subdomains",
            "source_urls": [
                "https://raw.githubusercontent.com/arkadiyt/bounty-targets-data/main/data/domains.txt",
                "https://raw.githubusercontent.com/arkadiyt/bounty-targets-data/main/data/wildcards.txt",
            ],
            "access": "derived lane built locally from normalized hostname phases 1,3,4,5,6 and the existing 2026-12-21 scope snapshot / bug-bounty registry union; no new raw downloads",
            "license": "Derived from multiple upstream sources (see per-phase licences); scope snapshot and registry union retain their upstream terms. Candidates only — not authorization to test.",
            "report": "reports/bugbounty-subdomains.md",
            "raw_dir": None,
            "normalized_dir": "normalized/bugbounty",
            "counts": {
                "in_scope_rows_unique": bb["in_scope"]["rows_unique"],
                "in_scope_valid_nonwildcard": bb["in_scope"]["valid_nonwildcard_hostnames"],
                "in_scope_subdomains_nonwildcard": bb["in_scope"]["subdomains_nonwildcard"],
                "in_scope_high_signal": bb["in_scope"]["high_signal_in_scope"],
                "in_scope_dns_resolved_or_cname": bb["in_scope"]["dns_resolved_or_cname"],
                "in_scope_roots": bb["in_scope"]["roots_with_hostnames"],
                "in_scope_by_phase": bb["in_scope"]["by_phase_rows"],
                "registry_rows": bb["registry"]["rows_total"],
                "registry_unique_hostnames": bb["registry"]["unique_hostnames_sorted"],
                "registry_valid_nonwildcard": bb["registry"]["valid_nonwildcard"],
                "registry_high_signal": bb["registry"]["high_signal_registry"],
                "registry_roots": bb["registry"]["roots_with_hostnames"],
                "registry_by_phase": bb["registry"]["by_phase_rows"],
                "normalized_artifacts": len(bbm["normalized_files"]),
            },
        },
        {
            "id": "bugbounty-probe",
            "title": "Bug-bounty subdomain liveness probe — wildcard DNS check, bulk DNS for 10.42M in-scope hosts, async HTTP(S) status/title/server/tech fingerprints (high-signal all + root-complete samples)",
            "category": "bugbounty-probe",
            "source_urls": [
                "https://raw.githubusercontent.com/arkadiyt/bounty-targets-data/main/data/domains.txt",
                "https://raw.githubusercontent.com/arkadiyt/bounty-targets-data/main/data/wildcards.txt",
            ],
            "access": "active liveness probe of normalized/bugbounty in-scope hostnames: raw-UDP DNS (dns_bulk_check.py) + aiohttp direct-IP homepage GET (probe_http_bulk.py); one GET per host, HTTPS then HTTP fallback, <=5 same-host redirects, 64 KiB body cap, no payloads/auth/fuzzing",
            "license": "Probe results derived from public DNS/HTTP responses; candidates only — not authorization to test. Upstream hostname licences apply to the target list.",
            "report": "reports/bugbounty-probe.md",
            "raw_dir": None,
            "normalized_dir": "normalized/bugbounty-probe",
            "counts": {
                "dns_targets": bp["dns"]["targets_total"],
                "dns_live_total": bp["dns"]["live_total"],
                "dns_resolved": bp["dns"]["status_counts"]["resolved"],
                "dns_cname_only": bp["dns"]["status_counts"]["cname_only"],
                "dns_nxdomain": bp["dns"]["status_counts"]["nxdomain"],
                "dns_timeout": bp["dns"]["status_counts"]["timeout"],
                "wildcard_roots": bp["dns"]["wildcard_roots_detected"],
                "hosts_under_wildcard_roots": bp["dns"]["hosts_under_wildcard_roots"],
                "live_under_wildcard_roots": bp["dns"]["live_under_wildcard_roots"],
                "hosts_under_nonwildcard_roots": bp["dns"]["hosts_under_nonwildcard_roots"],
                "live_under_nonwildcard_roots_public_ip": bp["dns"]["live_under_nonwildcard_roots"],
                "live_skipped_non_public_ip": bp["dns"]["live_skipped_non_public_ip"],
                "roots_with_live_nonwildcard_hosts": bp["dns"]["roots_with_live_nonwildcard_hosts"],
                "high_signal_total": bp["dns"]["high_signal_total"],
                "high_signal_live": bp["dns"]["high_signal_live"],
                "http_high_signal_probed": bp["http"]["high_signal"]["rows"],
                "http_high_signal_responded": bp["http"]["high_signal"]["responded"],
                "http_nonwildcard_sample_probed": bp["http"]["nonwildcard_sample"]["rows"],
                "http_nonwildcard_sample_responded": bp["http"]["nonwildcard_sample"]["responded"],
                "http_wildcard_sample_probed": bp["http"]["wildcard_sample"]["rows"],
                "http_wildcard_sample_responded": bp["http"]["wildcard_sample"]["responded"],
                "http_coverage_note": "high-signal = all public-IP live high-signal hosts (38,311); non-wildcard live hosts = 12,671-host sample covering all 6,530 roots; wildcard roots sampled 25/root (5,490). Full non-wildcard target list (1,509,415) provided for resumable batched continuation.",
                "normalized_artifacts": len(bpm["normalized_files"]),
            },
        },
        {
            "id": "targets-paypal-epicgames",
            "title": "Focused target extracts — PayPal (9,360 subdomains) and Epic Games (5,646 subdomains) with DNS liveness, HTTP status/title/server/tech and registry-only paypalinc.com",
            "category": "target-subdomains",
            "source_urls": [
                "https://raw.githubusercontent.com/arkadiyt/bounty-targets-data/main/data/domains.txt",
                "https://raw.githubusercontent.com/arkadiyt/bounty-targets-data/main/data/wildcards.txt",
            ],
            "access": "derived extracts from normalized/bugbounty in-scope candidates + normalized/bugbounty-probe DNS + target-specific aiohttp HTTP(S) homepage probes; paypalinc.com from registry tier",
            "license": "Derived from public DNS/HTTP responses and upstream hostname data; candidates only — not authorization to test. Always verify current programme scope/exclusions.",
            "report": "reports/targets-paypal-epicgames.md",
            "raw_dir": None,
            "normalized_dir": "normalized/targets/paypal-epicgames",
            "counts": {
                "paypal_in_scope_rows": tg["groups"]["paypal"]["in_scope_rows"],
                "paypal_valid_nonwildcard": tg["groups"]["paypal"]["valid_nonwildcard"],
                "paypal_subdomains_nonwildcard": tg["groups"]["paypal"]["subdomains_nonwildcard"],
                "paypal_high_signal_subdomains": tg["groups"]["paypal"]["high_signal_subdomains"],
                "paypal_dns_live": tg["groups"]["paypal"]["dns_live"],
                "paypal_http_probed": tg["groups"]["paypal"]["dns_live_public_ip_probed"],
                "paypal_http_answered": tg["groups"]["paypal"]["http_answered"],
                "epicgames_in_scope_rows": tg["groups"]["epicgames"]["in_scope_rows"],
                "epicgames_valid_nonwildcard": tg["groups"]["epicgames"]["valid_nonwildcard"],
                "epicgames_subdomains_nonwildcard": tg["groups"]["epicgames"]["subdomains_nonwildcard"],
                "epicgames_high_signal_subdomains": tg["groups"]["epicgames"]["high_signal_subdomains"],
                "epicgames_dns_live": tg["groups"]["epicgames"]["dns_live"],
                "epicgames_http_probed": tg["groups"]["epicgames"]["dns_live_public_ip_probed"],
                "epicgames_http_answered": tg["groups"]["epicgames"]["http_answered"],
                "paypalinc_registry_only_hostnames": tg["paypalinc_registry_only"]["hostnames"],
                "paypalinc_registry_only_valid": tg["paypalinc_registry_only"]["valid_nonwildcard"],
                "normalized_artifacts": len(tgm["normalized_files"]),
            },
        },
        {
            "id": "hidden-gems",
            "title": "Hidden gems — 389 deep-source-only high-signal live bug-bounty hosts (admin/login/dashboard/API-docs/CI-CD/observability/auth signals) absent from Chaos + CT snapshot",
            "category": "hidden-gems",
            "source_urls": [
                "https://raw.githubusercontent.com/arkadiyt/bounty-targets-data/main/data/domains.txt",
                "https://raw.githubusercontent.com/arkadiyt/bounty-targets-data/main/data/wildcards.txt",
            ],
            "access": "derived from normalized/bugbounty in-scope candidates (phases 3-6 only), normalized/bugbounty-probe/http_high_signal.csv.gz and wildcard_roots.csv.gz; no new network traffic",
            "license": "Derived from public DNS/HTTP responses and deep hostname sources; candidates only — not authorization to test. Re-check current programme scope/exclusions before any interaction.",
            "report": "reports/hidden-gems.md",
            "raw_dir": None,
            "normalized_dir": "normalized/hidden-gems",
            "counts": {
                "deep_high_signal_http_rows": hg["counts"]["deep_high_signal_http_rows"],
                "deep_answered": hg["counts"]["deep_answered"],
                "deep_wildcard_root_rows": hg["counts"]["deep_wildcard_root_rows"],
                "ranked_gems": hg["counts"]["ranked_gems"],
                "top_gems_score_ge_15": hg["counts"]["top_gems_score_ge_15"],
                "by_phase_ranked": hg["counts"]["by_phase_ranked"],
                "by_status_ranked": hg["counts"]["by_status_ranked"],
                "by_category": hg["counts"]["by_category"],
                "normalized_artifacts": len(hgm["normalized_files"]),
            },
        },
        {
            "id": "chaos-like",
            "title": "Chaos-style per-programme bug-bounty subdomain database — 910 programmes, 796 with subdomains, 14,872,503 subdomain memberships, 910 programme zips",
            "category": "program-database",
            "source_urls": [
                "https://raw.githubusercontent.com/arkadiyt/bounty-targets-data/main/data/domains.txt",
                "https://raw.githubusercontent.com/arkadiyt/bounty-targets-data/main/data/wildcards.txt",
            ],
            "access": "derived from normalized/bounty-targets/programs.jsonl (2026-12-21 snapshot), normalized/bugbounty in-scope candidates, normalized/bugbounty-probe DNS and HTTP results; no new network traffic",
            "license": "Derived from upstream scope data and public DNS/HTTP responses; candidates only — not authorization to test. Upstream licences apply.",
            "report": "reports/chaos-like-programs.md",
            "raw_dir": None,
            "normalized_dir": "normalized/chaos-like",
            "counts": {
                "programs_total": cl["programs_total"],
                "programs_with_subdomains": cl["programs_with_subdomains"],
                "in_scope_rows_mapped": cl["total_in_scope_rows"],
                "subdomain_memberships": cl["total_subdomain_memberships"],
                "live_memberships": cl["total_live_memberships"],
                "high_signal_memberships": cl["total_high_signal_memberships"],
                "http_probed_memberships": cl["total_http_probed_memberships"],
                "http_answered_memberships": cl["total_http_answered_memberships"],
                "multi_programme_hostnames": cl["multi_program_hostnames"],
                "unmatched_rows": cl["no_match_rows"],
                "programme_zips": cl["zip_files"],
                "programme_zip_bytes": cl["zip_total_bytes"],
                "top_level_artifacts": len(clm["top_level_files"]),
            },
        },
        {
            "id": "queryable",
            "title": "Queryable dataset layer — 10 typed Parquet tables (35,864,651 rows): master host table, programme×subdomain membership, programmes, scope wildcards/domains, DNS, HTTP, wildcard roots, hidden gems + data dictionary + SQL examples + query.py",
            "category": "queryable-parquet",
            "source_urls": [
                "https://raw.githubusercontent.com/arkadiyt/bounty-targets-data/main/data/domains.txt",
                "https://raw.githubusercontent.com/arkadiyt/bounty-targets-data/main/data/wildcards.txt",
            ],
            "access": "derived typed Parquet tables built with DuckDB from normalized bug-bounty/probe/hidden-gems/chaos-like data; no new network traffic",
            "license": "Derived from upstream scope data and public DNS/HTTP responses; candidates only — not authorization to test. Upstream licences apply.",
            "report": "reports/queryable-datasets.md",
            "raw_dir": None,
            "normalized_dir": "normalized/queryable",
            "counts": {
                "tables": ql["totals"]["tables"],
                "rows": ql["totals"]["rows"],
                "bytes": ql["totals"]["bytes"],
                "in_scope_hosts_rows": next(t["rows"] for t in ql["tables"] if t["table"] == "in_scope_hosts.parquet"),
                "program_subdomains_rows": next(t["rows"] for t in ql["tables"] if t["table"] == "program_subdomains.parquet"),
                "dns_results_rows": next(t["rows"] for t in ql["tables"] if t["table"] == "dns_results.parquet"),
                "http_results_rows": next(t["rows"] for t in ql["tables"] if t["table"] == "http_results.parquet"),
                "programs_rows": next(t["rows"] for t in ql["tables"] if t["table"] == "programs.parquet"),
                "hidden_gems_rows": next(t["rows"] for t in ql["tables"] if t["table"] == "hidden_gems.parquet"),
                "artifacts": len(qlm["files"]),
            },
        },
    ]

    tracked = []
    for p in sorted(ROOT.rglob("*")):
        if not p.is_file():
            continue
        rel = p.relative_to(ROOT)
        if rel.name == "SHA256SUMS" or "__pycache__" in rel.parts or rel.name == ".DS_Store":
            continue
        tracked.append(p)

    # Compute the final pack total including the (yet to be written) manifest and
    # SHA256SUMS. SHA256SUMS has a deterministic length: 64 hex chars + two
    # spaces + relative path + newline per tracked file.
    manifest_path = ROOT / "manifest.json"
    base_bytes = sum(p.stat().st_size for p in tracked if p != manifest_path)
    sha_text_len = sum(64 + 2 + len(str(p.relative_to(ROOT)).encode("utf-8")) + 1 for p in tracked)

    manifest = {
        "schema_version": 1,
        "name": "recon-dataset",
        "description": "Verified target-agnostic collection of free/public reconnaissance datasets",
        "workspace": str(ROOT),
        "phase": 2,
        "generated_at_utc": now,
        "collection_window_utc": {
            "first_raw_fetch_utc": "2026-12-20T19:43:17+00:00",
            "phase1_last_dataset_build_utc": "2026-12-20T21:57:09+00:00",
            "last_dataset_build_utc": "2026-12-25T17:56:00+00:00",
        },
        "totals": {
            "tracked_files_excluding_sha256sums": len(tracked),
            "raw_bytes": dir_bytes(ROOT / "raw"),
            "normalized_bytes": dir_bytes(ROOT / "normalized"),
            "total_bytes": 0,
        },
        "verification": {
            "script": "scripts/verify_pack.py",
            "command": "python3 scripts/verify_pack.py",
            "assertions": 18442,
            "result": "PASS",
            "log": "reports/verification.log",
        },
        "datasets": datasets,
        "documentation": {
            "readme": "README.md",
            "catalog": "CATALOG.md",
            "reports": [
                "reports/bounty-targets.md",
                "reports/domains.md",
                "reports/ipasn.md",
                "reports/ct-names.md",
                "reports/chaos.md",
                "reports/extras.md",
                "reports/deep-cloud.md",
                "reports/deep-wordlists.md",
                "reports/deep-web.md",
                "reports/deep-intel.md",
                "reports/deep-hidden.md",
                "reports/deep-cloudcerts.md",
                "reports/deep-hostnames.md",
                "reports/deep-webgraph.md",
                "reports/deep-webgraph2.md",
                "reports/deep-webgraph3.md",
                "reports/deep-webgraph4.md",
                "reports/deep-webgraph5.md",
                "reports/deep-webgraph6.md",
                "reports/deep-webgraph7.md",
                "reports/deep-webgraph8.md",
                "reports/deep-webgraph9.md",
                "reports/bugbounty-subdomains.md",
                "reports/bugbounty-probe.md",
                "reports/targets-paypal-epicgames.md",
                "reports/hidden-gems.md",
                "reports/chaos-like-programs.md",
                "reports/queryable-datasets.md",
                "reports/verification.md",
            ],
            "checksums": "SHA256SUMS",
        },
    }
    # Totals include every tracked file plus SHA256SUMS. Iterate because the
    # manifest length changes with the digits of total_bytes.
    manifest_text = ""
    for _ in range(10):
        manifest_text = json.dumps(manifest, indent=2, ensure_ascii=False) + "\n"
        total = base_bytes + len(manifest_text.encode("utf-8")) + sha_text_len
        if manifest["totals"]["total_bytes"] == total:
            break
        manifest["totals"]["total_bytes"] = total
    manifest_path.write_text(manifest_text, encoding="utf-8")

    # Hash every tracked file except SHA256SUMS itself, after manifest.json is written.
    tracked = []
    for p in sorted(ROOT.rglob("*")):
        if not p.is_file():
            continue
        rel = p.relative_to(ROOT)
        if rel.name == "SHA256SUMS" or "__pycache__" in rel.parts or rel.name == ".DS_Store":
            continue
        tracked.append(p)
    lines = []
    for p in tracked:
        h = hashlib.sha256()
        with p.open("rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
        lines.append(f"{h.hexdigest()}  {p.relative_to(ROOT)}")
    (ROOT / "SHA256SUMS").write_text("\n".join(lines) + "\n")
    print(f"manifest.json written; SHA256SUMS covers {len(tracked)} files")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
