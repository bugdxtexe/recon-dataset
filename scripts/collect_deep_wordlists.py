#!/usr/bin/env python3
"""Collect deep recon wordlists, endpoint/parameter dictionaries and web-technology fingerprints.

Scope (task-7): raw/deep-wordlists/, normalized/deep-wordlists/, reports/deep-wordlists.md,
and this script.  Python 3 standard library only.

Usage:
    python3 scripts/collect_deep_wordlists.py                 # reuse verified raw files, regenerate all derived outputs
    python3 scripts/collect_deep_wordlists.py --refresh       # re-download every raw artifact from upstream
    python3 scripts/collect_deep_wordlists.py --probe         # re-run live candidate/rejection probes (network)
    python3 scripts/collect_deep_wordlists.py --refresh --probe

Raw files are byte-identical upstream payloads (no edits).  Provenance is written to
raw/deep-wordlists/provenance.jsonl and raw/deep-wordlists/<dataset>/PROVENANCE.json.
Rejected/alternative candidates and their live HTTP probes are stored in
raw/deep-wordlists/probes.jsonl.  Normalized outputs are deterministically gzipped.
"""

from __future__ import annotations

import argparse
import ast
import csv
import datetime as dt
import email.utils
import gzip
import hashlib
import heapq
import io
import ipaddress
import json
import re
import sys
import tarfile
import time
import urllib.error
import urllib.request
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RAW_DIR = ROOT / "raw" / "deep-wordlists"
NORM_DIR = ROOT / "normalized" / "deep-wordlists"
REPORT_PATH = ROOT / "reports" / "deep-wordlists.md"
PROV_JSONL = RAW_DIR / "provenance.jsonl"
PROBES_JSONL = RAW_DIR / "probes.jsonl"
RAW_BUDGET_BYTES = 250 * 1024 * 1024  # 250 MiB hard cap for the raw tree
UA = "recon-dataset-deep-wordlists/1.0 (local research; stdlib urllib)"

# ---------------------------------------------------------------------------
# Upstream roots
# ---------------------------------------------------------------------------
ASSETNOTE_RAW = "https://raw.githubusercontent.com/assetnote/wordlists/master/"
ASSETNOTE_CDN = "https://wordlists-cdn.assetnote.io/data/"
SECLISTS_RAW = "https://raw.githubusercontent.com/danielmiessler/SecLists/master/"
DIRSEARCH_RAW = "https://raw.githubusercontent.com/maurosoria/dirsearch/master/"
FUZZDB_RAW = "https://raw.githubusercontent.com/fuzzdb-project/fuzzdb/master/"
GRAPHQL_RAW = "https://raw.githubusercontent.com/Escape-Technologies/graphql-wordlist/main/"
WEBAPP_RAW = "https://raw.githubusercontent.com/enthec/webappanalyzer/main/"
WAPPZ_RAW = "https://raw.githubusercontent.com/projectdiscovery/wappalyzergo/main/"
CDNCHECK_RAW = "https://raw.githubusercontent.com/projectdiscovery/cdncheck/main/"
HTTPX_RAW = "https://raw.githubusercontent.com/projectdiscovery/httpx/dev/"
WHATWEB_RAW = "https://raw.githubusercontent.com/urbanadventurer/WhatWeb/master/"
WAFW00F_RAW = "https://raw.githubusercontent.com/EnableSecurity/wafw00f/master/"
WHATWEB_TARBALL = "https://codeload.github.com/urbanadventurer/WhatWeb/tar.gz/refs/heads/master"
WAFW00F_TARBALL = "https://codeload.github.com/EnableSecurity/wafw00f/tar.gz/refs/heads/master"

# ---------------------------------------------------------------------------
# Dataset metadata (licence evidence is kept verbatim-adjacent to the raw files)
# ---------------------------------------------------------------------------
DATASETS = {
    "assetnote-wordlists": {
        "title": "Assetnote Wordlists — automated HTTP-Archive content discovery plus manual GitHub-derived dictionaries",
        "homepage": "https://wordlists.assetnote.io/",
        "repo": "https://github.com/assetnote/wordlists",
        "license": "Apache-2.0",
        "license_url": ASSETNOTE_RAW + "LICENSE",
        "license_evidence": (
            "Repo LICENSE is the Apache License 2.0 (Copyright 2020 Assetnote); README.md 'License' block declares "
            "Apache-2.0. The automated lists are generated from HTTP Archive crawl data; HTTP Archive's own dataset "
            "licence was not separately verified (same caveat as the phase-1 extras pack)."
        ),
        "why": (
            "13 curated high-signal lists: httparchive_directories_1m (703k lines), apiroutes (364k), parameters "
            "(376k), php/html/aspx/jsp/cgi/txt/xml filename dictionaries, .bak backups, and two GitHub-derived general "
            "wordlists (no-underscores and with-underscores). Automated lists are the 2026-02-27 snapshot."
        ),
    },
    "seclists-web-content": {
        "title": "SecLists Discovery/Web-Content — curated directories, raft, API, GraphQL, parameter, backup and technology-specific path lists",
        "homepage": "https://github.com/danielmiessler/SecLists/tree/master/Discovery/Web-Content",
        "repo": "https://github.com/danielmiessler/SecLists",
        "license": "MIT",
        "license_url": SECLISTS_RAW + "LICENSE",
        "license_evidence": (
            "LICENSE = MIT (Copyright 2018 Daniel Miessler); repository README states MIT. Only curated "
            "Discovery/Web-Content lists were copied; password/login fuzz lists, CMS dumps and exploit payload "
            "libraries were excluded."
        ),
        "why": (
            "Curated 85-file selection: common/combined/DirBuster lists (small/medium/big), raft "
            "directories/words/files/extensions (small/medium/large), API endpoints/actions/objects, GraphQL names, "
            "Burp parameter names, DB backups, quickhits and technology-specific paths (Service-Specific, Web-Servers, "
            "SAP, Roundcube, AD, coldfusion, domino, hashicorp, oauth scopes, MCP server)."
        ),
    },
    "dirsearch": {
        "title": "dirsearch built-in wordlist database (dicc, categories and templates)",
        "homepage": "https://github.com/maurosoria/dirsearch/tree/master/db",
        "repo": "https://github.com/maurosoria/dirsearch",
        "license": "GPL-2.0 (README license section; no standalone LICENSE file in repo tree)",
        "license_url": DIRSEARCH_RAW + "README.md",
        "license_evidence": (
            "GitHub API repo metadata has license=null and the master tree contains no LICENSE file. README.md "
            "'License' section: 'Copyright (C) Mauro Soria (maurosoria@gmail.com) / License: GNU General Public "
            "License, version 2.' and the README badge says GNU General Public License. Accepted with this README-only "
            "license-evidence caveat; raw README is stored next to db/."
        ),
        "why": (
            "43 curated db lists: dicc.txt (143,534 B), category dictionaries (common, web, backups, conf, db, "
            "extensions, logs, vcs, keys, dotnet/java/node/php/python/infra) and templates (api/admin/auth/backups/"
            "crud/db/logs). keys.txt contains only file names (.key, .pem, .ssh/id_rsa ...), not credential material."
        ),
    },
    "fuzzdb-discovery": {
        "title": "FuzzDB discovery subsets (predictable file paths, extension and CMS path dictionaries)",
        "homepage": "https://github.com/fuzzdb-project/fuzzdb/tree/master/discovery",
        "repo": "https://github.com/fuzzdb-project/fuzzdb",
        "license": "BSD-style + CC-BY-3.0 + Apache-2.0 + MIT (mixed; _copyright.txt)",
        "license_url": FUZZDB_RAW + "_copyright.txt",
        "license_evidence": (
            "_copyright.txt contains BSD-style terms for fuzzdb (Copyright 2010-2019 Adam Muntner), a CC-BY-3.0 "
            "statement, Apache-2.0 for Skipfish-derived dictionaries and an MIT block. Only non-backdoor "
            "discovery/predictable-filepaths subsets were selected; attack/, web-backdoors/ and "
            "wordlists-user-passwd/ were excluded by scope policy."
        ),
        "why": (
            "17 small discovery files: KitchensinkDirectories, Skipfish wordlist, common extensions/backup/compressed "
            "extensions, 3-char extension brute, Unix dotfiles, well-known RFC 5785, proxy-conf, TFTP, common HTTP "
            "methods, URI schemes, WebSocket subprotocols, WordPress and top-225 WordPress plugin paths."
        ),
    },
    "graphql-wordlist": {
        "title": "Escape-Technologies/graphql-wordlist — GraphQL operations, fields, types and arguments",
        "homepage": "https://github.com/Escape-Technologies/graphql-wordlist",
        "repo": "https://github.com/Escape-Technologies/graphql-wordlist",
        "license": "AGPL-3.0",
        "license_url": GRAPHQL_RAW + "LICENSE",
        "license_evidence": (
            "LICENSE is the GNU Affero General Public License v3.0 (35,523 B); GitHub API spdx_id=AGPL-3.0. The "
            "README does not separately state a licence. Copyleft: redistribution of the raw files or derivatives must "
            "comply with AGPL-3.0."
        ),
        "why": (
            "10k and 100k tier wordlists (12 TXT files per tier): argument/field/mutationField/mutationType/"
            "operationField/operationType/overall/queryField/queryType/subscriptionField/subscriptionType/type names. "
            "Root single-file wordlists and CSVs (19.2 MB and 42.2 MB) were not downloaded to stay within budget."
        ),
    },
    "webappanalyzer": {
        "title": "enthec/webappanalyzer technology database (Wappalyzer continuation, per-letter JSON)",
        "homepage": "https://github.com/enthec/webappanalyzer",
        "repo": "https://github.com/enthec/webappanalyzer",
        "license": "GPL-3.0",
        "license_url": WEBAPP_RAW + "LICENSE",
        "license_evidence": (
            "LICENSE is GNU GPL v3.0 (35,149 B); GitHub API spdx_id=GPL-3.0; README badge links GPL-3.0 and calls "
            "the project a continuation of Wappalyzer after it went private in August 2023."
        ),
        "why": (
            "Upstream technology fingerprint database: 27 per-letter src/technologies/*.json files (3.35 MB), "
            "category and group maps, schema and core metadata. Icon/image tree (69 MB) intentionally not downloaded."
        ),
    },
    "wappalyzergo": {
        "title": "ProjectDiscovery wappalyzergo fingerprint database (JSON data)",
        "homepage": "https://github.com/projectdiscovery/wappalyzergo",
        "repo": "https://github.com/projectdiscovery/wappalyzergo",
        "license": "MIT",
        "license_url": WAPPZ_RAW + "LICENSE.md",
        "license_evidence": (
            "LICENSE.md is MIT (Copyright 2021 ProjectDiscovery, Inc.); GitHub API spdx_id=MIT; README describes "
            "normalized regexes and an auto-updating Wappalyzer fingerprint database."
        ),
        "why": (
            "fingerprints_data.json (7,756 apps, 3,849,126 B) and categories_data.json (108 categories). "
            "This is the technology database consumed by ProjectDiscovery httpx."
        ),
    },
    "whatweb": {
        "title": "WhatWeb active plugin database (1,834 Ruby plugins in upstream master tarball)",
        "homepage": "https://github.com/urbanadventurer/WhatWeb",
        "repo": "https://github.com/urbanadventurer/WhatWeb",
        "license": "GPL-2.0",
        "license_url": WHATWEB_RAW + "LICENSE",
        "license_evidence": (
            "LICENSE is GNU GPL v2 (18,092 B); README.md states 'License: GPLv2'; GitHub API spdx_id=GPL-2.0. "
            "Active plugins/ indexed; plugins-disabled/ (30 plugins) not indexed."
        ),
        "why": (
            "Repository snapshot tarball (3,675,352 B compressed) contains 1,834 active plugins/*.rb. "
            "Normalized index extracts plugin names, descriptions, websites, versions, indicator-key counts and "
            "passive/aggressive flags; raw Ruby signatures remain authoritative in the tarball."
        ),
    },
    "wafw00f": {
        "title": "wafw00f WAF detection plugin signatures",
        "homepage": "https://github.com/EnableSecurity/wafw00f",
        "repo": "https://github.com/EnableSecurity/wafw00f",
        "license": "BSD-3-Clause",
        "license_url": WAFW00F_RAW + "LICENSE",
        "license_evidence": (
            "LICENSE is BSD 3-Clause (Copyright 2009-2026 WAFW00F Developers); GitHub API spdx_id=BSD-3-Clause; "
            "plugin file headers point to LICENSE."
        ),
        "why": (
            "Repository snapshot tarball (56,160 B compressed) with 172 plugin modules. Normalized index extracts "
            "NAME and matchHeader/matchCookie/matchContent/matchStatus/matchReason call literals into a WAF vendor "
            "signature index."
        ),
    },
    "cdncheck": {
        "title": "ProjectDiscovery cdncheck CDN/WAF/cloud provider ranges and CNAME data",
        "homepage": "https://github.com/projectdiscovery/cdncheck",
        "repo": "https://github.com/projectdiscovery/cdncheck",
        "license": "MIT",
        "license_url": CDNCHECK_RAW + "LICENSE.md",
        "license_evidence": (
            "LICENSE.md is MIT (Copyright 2021 ProjectDiscovery, Inc.); README badge license-MIT; GitHub API "
            "spdx_id=MIT."
        ),
        "why": (
            "sources_data.json (2,536,031 B) with cdn/waf/cloud provider ranges and common CNAME suffixes. "
            "Used to build CDN/WAF/cloud fingerprints; CIDR validity is checked during normalization."
        ),
    },
    "httpx-deps": {
        "title": "ProjectDiscovery httpx dependency evidence (no standalone technology database)",
        "homepage": "https://github.com/projectdiscovery/httpx",
        "repo": "https://github.com/projectdiscovery/httpx",
        "license": "MIT",
        "license_url": HTTPX_RAW + "LICENSE.md",
        "license_evidence": (
            "LICENSE.md is MIT; go.mod pins github.com/projectdiscovery/wappalyzergo v0.3.14 and "
            "github.com/projectdiscovery/cdncheck v1.4.0. The httpx tree contains no standalone tech JSON/Go data "
            "file: it consumes wappalyzergo and cdncheck, both collected as separate datasets."
        ),
        "why": (
            "Fetched go.mod, README.md and LICENSE.md to document that httpx tech detection is delegated to "
            "wappalyzergo (fingerprints) and cdncheck (CDN/WAF/cloud). No duplicate tech DB was downloaded."
        ),
    },
}

# ---------------------------------------------------------------------------
# Raw file specifications
# ---------------------------------------------------------------------------
RAW_SPECS: list[dict] = []


def add_raw(dataset: str, rel_path: str, url: str, role: str, categories=None, primary: bool = False):
    RAW_SPECS.append(
        {
            "dataset": dataset,
            "rel_path": rel_path,
            "url": url,
            "role": role,
            "categories": categories,
            "primary": primary,
        }
    )


# --- assetnote -------------------------------------------------------------
add_raw("assetnote-wordlists", "LICENSE", ASSETNOTE_RAW + "LICENSE", "license text (Apache-2.0)")
add_raw("assetnote-wordlists", "README.md", ASSETNOTE_RAW + "README.md", "upstream README (license block, generation notes)")
add_raw("assetnote-wordlists", "data/automated.json", ASSETNOTE_RAW + "data/automated.json", "automated wordlist index (names, line counts, sizes)")
add_raw("assetnote-wordlists", "data/manual.json", ASSETNOTE_RAW + "data/manual.json", "manual wordlist index (descriptions, line counts, sizes)")

ASSETNOTE_LISTS = {
    "data/automated/httparchive_directories_1m_2026_02_27.txt": ["directories"],
    "data/automated/httparchive_apiroutes_2026_02_27.txt": ["api_routes"],
    "data/automated/httparchive_parameters_top_1m_2026_02_27.txt": ["parameters"],
    "data/automated/httparchive_php_2026_02_27.txt": ["files"],
    "data/automated/httparchive_html_htm_2026_02_27.txt": ["files"],
    "data/automated/httparchive_aspx_asp_cfm_svc_ashx_asmx_2026_02_27.txt": ["files"],
    "data/automated/httparchive_jsp_jspa_do_action_2026_02_27.txt": ["files"],
    "data/automated/httparchive_cgi_pl_2026_02_27.txt": ["files"],
    "data/automated/httparchive_txt_2026_02_27.txt": ["files"],
    "data/automated/httparchive_xml_2026_02_27.txt": ["files"],
    "data/manual/bak.txt": ["backups"],
    "data/manual/wordlist_no_underscores.txt": ["words"],
    "data/manual/wordlist_with_underscores.txt": ["words"],
}
for rel, cats in ASSETNOTE_LISTS.items():
    add_raw(
        "assetnote-wordlists",
        rel,
        ASSETNOTE_CDN + rel[len("data/"):],
        f"wordlist [{'/'.join(cats)}]",
        categories=cats,
        primary=(rel in {
            "data/automated/httparchive_directories_1m_2026_02_27.txt",
            "data/automated/httparchive_apiroutes_2026_02_27.txt",
            "data/automated/httparchive_parameters_top_1m_2026_02_27.txt",
        }),
    )

# --- seclists Web-Content --------------------------------------------------
SECLISTS_DOCS = [
    ("LICENSE", SECLISTS_RAW + "LICENSE", "license text (MIT)"),
    ("README.md", SECLISTS_RAW + "README.md", "upstream repository README (MIT)"),
    ("Discovery/Web-Content/README.md", SECLISTS_RAW + "Discovery/Web-Content/README.md", "directory README describing lists/credits"),
]
for rel, url, role in SECLISTS_DOCS:
    add_raw("seclists-web-content", rel, url, role)

# relative to Discovery/Web-Content/
WEB_CONTENT_CATEGORIES = {
    # directories / high-signal content discovery
    "common.txt": ["directories"],
    "common_directories.txt": ["directories"],
    "combined_directories.txt": ["directories"],
    "DirBuster-2007_directory-list-2.3-small.txt": ["directories"],
    "DirBuster-2007_directory-list-2.3-medium.txt": ["directories"],
    "DirBuster-2007_directory-list-2.3-big.txt": ["directories"],
    "raft-small-directories.txt": ["directories"],
    "raft-medium-directories.txt": ["directories"],
    "raft-large-directories.txt": ["directories"],
    "quickhits.txt": ["high_signal"],
    # general word stems
    "raft-small-words.txt": ["words"],
    "raft-medium-words.txt": ["words"],
    "raft-large-words.txt": ["words"],
    # files / extensions / content types
    "raft-small-files.txt": ["files"],
    "raft-medium-files.txt": ["files"],
    "raft-large-files.txt": ["files"],
    "raft-small-extensions.txt": ["files"],
    "raft-medium-extensions.txt": ["files"],
    "raft-large-extensions.txt": ["files"],
    "web-all-content-types.txt": ["files"],
    "web-extensions-big.txt": ["files"],
    "web-extensions.txt": ["files"],
    # high-signal metadata files
    "dsstorewordlist.txt": ["high_signal"],
    "UnixDotfiles.fuzz.txt": ["high_signal"],
    "versioning_metafiles.txt": ["high_signal"],
    "rssfeed-files.txt": ["high_signal"],
    "reverse-proxy-inconsistencies.txt": ["high_signal"],
    # API endpoint dictionaries
    "common-api-endpoints-mazen160.txt": ["api_routes"],
    "api/actions.txt": ["api_routes"],
    "api/actions-lowercase.txt": ["api_routes"],
    "api/actions-uppercase.txt": ["api_routes"],
    "api/api-endpoints.txt": ["api_routes"],
    "api/api-endpoints-res.txt": ["api_routes"],
    "api/api-seen-in-wild.txt": ["api_routes"],
    "api/ispsystem_billmanager_api.txt": ["api_routes"],
    "api/objects.txt": ["api_routes"],
    "api/objects-lowercase.txt": ["api_routes"],
    "api/objects-uppercase.txt": ["api_routes"],
    "api/salesforce-aura-objects.txt": ["api_routes"],
    # GraphQL
    "graphql.txt": ["graphql"],
    # parameters
    "burp-parameter-names.txt": ["parameters"],
    # backups
    "Common-DB-Backups.txt": ["backups"],
    # cloud / infra
    "hashicorp-consul-api.txt": ["cloud_infra"],
    "hashicorp-vault.txt": ["cloud_infra"],
    "Service-Specific/Docker-API.txt": ["cloud_infra"],
    "Service-Specific/Kubernetes.txt": ["cloud_infra"],
    "Service-Specific/Elasticsearch-Kibana.txt": ["cloud_infra"],
    # technology-specific path dictionaries
    "mcp-server.txt": ["tech_specific"],
    "oauth-oidc-scopes.txt": ["tech_specific"],
    "sap-analytics-cloud.txt": ["tech_specific"],
    "wso2-enterprise-integrator.txt": ["tech_specific"],
    "SAP-NetWeaver.txt": ["tech_specific"],
    "Roundcube-123.txt": ["tech_specific"],
    "coldfusion.txt": ["tech_specific"],
    "domino-dirs-coldfusion39.txt": ["tech_specific"],
    "domino-endpoints-coldfusion39.txt": ["tech_specific"],
    "ActiveDirectory-small.txt": ["tech_specific"],
    "Microsoft-Frontpage.txt": ["tech_specific"],
    "netware.txt": ["tech_specific"],
    "ntlm-directories.txt": ["tech_specific"],
    "Service-Specific/GitLab.txt": ["tech_specific"],
    "Service-Specific/Grafana.txt": ["tech_specific"],
    "Service-Specific/HP-System-Management-Homepage.txt": ["tech_specific"],
    "Service-Specific/IBM-WebSphere-Application-Server.txt": ["tech_specific"],
    "Service-Specific/Jenkins-Hudson.txt": ["tech_specific"],
    "Service-Specific/Keycloak-Identity-Access-Management.txt": ["tech_specific"],
    "Service-Specific/Microsoft-Forefront-Identity-Manager.txt": ["tech_specific"],
    "Service-Specific/Oracle-WebLogic.txt": ["tech_specific"],
    "Service-Specific/Prometheus-Alertmanager.txt": ["tech_specific"],
    "Service-Specific/PulseSecure-VPN.txt": ["tech_specific"],
    "Service-Specific/Swagger.txt": ["tech_specific"],
    "Service-Specific/confluence-administration.txt": ["tech_specific"],
    "Service-Specific/openwrt-luci-enpoints.txt": ["tech_specific"],
    "Service-Specific/rstp.txt": ["tech_specific"],
    "Web-Servers/Apache-Axis.txt": ["tech_specific"],
    "Web-Servers/Apache-Tomcat.txt": ["tech_specific"],
    "Web-Servers/Apache.txt": ["tech_specific"],
    "Web-Servers/Glassfish-Sun-Microsystems.txt": ["tech_specific"],
    "Web-Servers/IIS-POST.txt": ["tech_specific"],
    "Web-Servers/IIS-systemweb.txt": ["tech_specific"],
    "Web-Servers/IIS.txt": ["tech_specific"],
    "Web-Servers/JBoss.txt": ["tech_specific"],
    "Web-Servers/Java-Servlet-Runner-Adobe-JRun.txt": ["tech_specific"],
    "Web-Servers/Oracle-Sun-iPlanet.txt": ["tech_specific"],
    "Web-Servers/nginx.txt": ["tech_specific"],
}
for rel, cats in WEB_CONTENT_CATEGORIES.items():
    add_raw(
        "seclists-web-content",
        "Discovery/Web-Content/" + rel,
        SECLISTS_RAW + "Discovery/Web-Content/" + rel,
        f"wordlist [{'/'.join(cats)}]",
        categories=cats,
        primary=(rel in {"common.txt", "DirBuster-2007_directory-list-2.3-big.txt", "raft-large-directories.txt",
                         "api/api-endpoints.txt", "graphql.txt", "burp-parameter-names.txt", "quickhits.txt"}),
    )

# --- dirsearch -------------------------------------------------------------
add_raw("dirsearch", "README.md", DIRSEARCH_RAW + "README.md", "upstream README (license section; no standalone LICENSE file)")

DIRSEARCH_CATEGORIES = {
    "db/dicc.txt": ["directories"],
    "db/categories/common.txt": ["directories"],
    "db/categories/aggressive.txt": ["directories"],
    "db/categories/web.txt": ["directories"],
    "db/categories/backups.txt": ["backups"],
    "db/categories/conf.txt": ["files"],
    "db/categories/db.txt": ["files"],
    "db/categories/extensions.txt": ["files"],
    "db/categories/logs.txt": ["files"],
    "db/categories/vcs.txt": ["high_signal"],
    "db/categories/keys.txt": ["high_signal"],
    "db/templates/api.txt": ["api_routes"],
    "db/templates/admin.txt": ["high_signal"],
    "db/templates/auth.txt": ["high_signal"],
    "db/templates/backups.txt": ["high_signal"],
    "db/templates/crud.txt": ["high_signal"],
    "db/templates/db.txt": ["high_signal"],
    "db/templates/logs.txt": ["high_signal"],
}
for rel in [
    "db/categories/coldfusion/coldfusion.txt",
    "db/categories/dotnet/aspx.txt", "db/categories/dotnet/core.txt", "db/categories/dotnet/mvc.txt",
    "db/categories/java/jsf.txt", "db/categories/java/jsp.txt", "db/categories/java/spring.txt",
    "db/categories/node/express.txt",
    "db/categories/php/cakephp.txt", "db/categories/php/codeigniter.txt", "db/categories/php/drupal.txt",
    "db/categories/php/joomla.txt", "db/categories/php/laravel.txt", "db/categories/php/magento.txt",
    "db/categories/php/plugins-full.txt", "db/categories/php/plugins-vulnerable.txt",
    "db/categories/php/symfony.txt", "db/categories/php/wordpress.txt", "db/categories/php/yii.txt",
    "db/categories/python/django.txt", "db/categories/python/fastapi.txt", "db/categories/python/flask.txt",
]:
    DIRSEARCH_CATEGORIES[rel] = ["tech_specific"]
for rel in ["db/categories/infra/aws.txt", "db/categories/infra/docker.txt", "db/categories/infra/k8s.txt"]:
    DIRSEARCH_CATEGORIES[rel] = ["cloud_infra"]
for rel, cats in DIRSEARCH_CATEGORIES.items():
    add_raw(
        "dirsearch",
        rel,
        DIRSEARCH_RAW + rel,
        f"wordlist [{'/'.join(cats)}]",
        categories=cats,
        primary=(rel == "db/dicc.txt"),
    )

# --- fuzzdb ----------------------------------------------------------------
add_raw("fuzzdb-discovery", "_copyright.txt", FUZZDB_RAW + "_copyright.txt", "copyright/license notice (BSD-style + CC-BY-3.0 + Apache-2.0 + MIT components)")
add_raw("fuzzdb-discovery", "README.md", FUZZDB_RAW + "README.md", "upstream README (discovery structure, attribution)")
FUZZDB_CATEGORIES = {
    "discovery/predictable-filepaths/KitchensinkDirectories.txt": ["directories"],
    "discovery/predictable-filepaths/filename-dirname-bruteforce/WordlistSkipfish.txt": ["directories"],
    "discovery/predictable-filepaths/filename-dirname-bruteforce/CommonWebExtensions.txt": ["files"],
    "discovery/predictable-filepaths/filename-dirname-bruteforce/Extensions.Common.txt": ["files"],
    "discovery/predictable-filepaths/filename-dirname-bruteforce/Extensions.Compressed.txt": ["files"],
    "discovery/predictable-filepaths/filename-dirname-bruteforce/Extensions.Mostcommon.txt": ["files"],
    "discovery/predictable-filepaths/filename-dirname-bruteforce/Extensions.Backup.txt": ["files"],
    "discovery/predictable-filepaths/filename-dirname-bruteforce/3CharExtBrute.txt": ["files"],
    "discovery/predictable-filepaths/UnixDotfiles.txt": ["high_signal"],
    "discovery/predictable-filepaths/wellknown-rfc5785.txt": ["high_signal"],
    "discovery/predictable-filepaths/proxy-conf.txt": ["high_signal"],
    "discovery/predictable-filepaths/tftp.txt": ["high_signal"],
    "discovery/common-methods/common-methods.txt": ["high_signal"],
    "discovery/URI_SCHEMES/IANA_registerd_URI_schemes.txt": ["high_signal"],
    "discovery/WebSocket/WebSocket-subprotocols.txt": ["high_signal"],
    "discovery/predictable-filepaths/cms/wordpress.txt": ["tech_specific"],
    "discovery/predictable-filepaths/cms/wp_plugins_top225.txt": ["tech_specific"],
}
for rel, cats in FUZZDB_CATEGORIES.items():
    add_raw(
        "fuzzdb-discovery",
        rel,
        FUZZDB_RAW + rel,
        f"wordlist [{'/'.join(cats)}]",
        categories=cats,
        primary=(rel == "discovery/predictable-filepaths/KitchensinkDirectories.txt"),
    )

# --- graphql wordlist ------------------------------------------------------
add_raw("graphql-wordlist", "LICENSE", GRAPHQL_RAW + "LICENSE", "license text (AGPL-3.0)")
add_raw("graphql-wordlist", "README.md", GRAPHQL_RAW + "README.md", "upstream README (wordlist tiers/categories)")
GRAPHQL_CATEGORIES = {}
for tier in ("10k", "100k"):
    for name in [
        "argumentWordlist", "fieldWordlist", "mutationFieldWordlist", "mutationTypeWordlist",
        "operationFieldWordlist", "operationTypeWordlist", "overallWordlist", "queryFieldWordlist",
        "queryTypeWordlist", "subscriptionFieldWordlist", "subscriptionTypeWordlist", "typeWordlist",
    ]:
        GRAPHQL_CATEGORIES[f"wordlists/{tier}/{name}-{tier}.txt"] = ["graphql"]
for rel, cats in GRAPHQL_CATEGORIES.items():
    add_raw(
        "graphql-wordlist",
        rel,
        GRAPHQL_RAW + rel,
        f"wordlist [{'/'.join(cats)}] ({rel.split('/')[1]} tier)",
        categories=cats,
        primary=rel.endswith("overallWordlist-100k.txt"),
    )

# --- webappanalyzer --------------------------------------------------------
for rel, role in [
    ("LICENSE", "license text (GPL-3.0)"),
    ("README.md", "upstream README (project continuation/license)"),
    ("schema.json", "technology JSON schema"),
    ("src/categories.json", "category id -> name/group map"),
    ("src/groups.json", "category group map"),
]:
    add_raw("webappanalyzer", rel, WEBAPP_RAW + rel, role)
for letter in ["_"] + [chr(c) for c in range(ord("a"), ord("z") + 1)]:
    rel = f"src/technologies/{letter}.json"
    add_raw("webappanalyzer", rel, WEBAPP_RAW + rel, f"technology signatures ({letter}.json)", primary=(letter == "a"))

# --- wappalyzergo ----------------------------------------------------------
for rel, role in [
    ("LICENSE.md", "license text (MIT)"),
    ("README.md", "upstream README (database/update notes)"),
    ("fingerprints_data.json", "primary: app fingerprint database (apps keyed by technology name)"),
    ("categories_data.json", "category id -> name/group map"),
]:
    add_raw("wappalyzergo", rel, WAPPZ_RAW + rel, role, primary=(rel == "fingerprints_data.json"))

# --- whatweb ---------------------------------------------------------------
add_raw("whatweb", "whatweb-master.tar.gz", WHATWEB_TARBALL, "primary: upstream repository snapshot tarball (all 1834 active plugins/*.rb)", primary=True)
add_raw("whatweb", "LICENSE", WHATWEB_RAW + "LICENSE", "license text (GPL-2.0)")
add_raw("whatweb", "README.md", WHATWEB_RAW + "README.md", "upstream README (license statement, plugin count)")

# --- wafw00f ---------------------------------------------------------------
add_raw("wafw00f", "wafw00f-master.tar.gz", WAFW00F_TARBALL, "primary: upstream repository snapshot tarball (172 plugins/*.py)", primary=True)
add_raw("wafw00f", "LICENSE", WAFW00F_RAW + "LICENSE", "license text (BSD-3-Clause)")
add_raw("wafw00f", "README.md", WAFW00F_RAW + "README.md", "upstream README")

# --- cdncheck --------------------------------------------------------------
for rel, role in [
    ("sources_data.json", "primary: CDN/WAF/cloud provider ranges + common CNAME entries"),
    ("LICENSE.md", "license text (MIT)"),
    ("README.md", "upstream README (provider detection, license badge)"),
]:
    add_raw("cdncheck", rel, CDNCHECK_RAW + rel, role, primary=(rel == "sources_data.json"))

# --- httpx dependency evidence --------------------------------------------
add_raw("httpx-deps", "go.mod", HTTPX_RAW + "go.mod", "dependency evidence: wappalyzergo/cdncheck versions")
add_raw("httpx-deps", "README.md", HTTPX_RAW + "README.md", "upstream README (tech-detect feature)")
add_raw("httpx-deps", "LICENSE.md", HTTPX_RAW + "LICENSE.md", "license text (MIT)")

# ---------------------------------------------------------------------------
# Rejected / alternative candidate probes (live HTTP evidence)
# ---------------------------------------------------------------------------
PROBE_SPECS = [
    {
        "probe_id": "assetnote-best-dns-wordlist",
        "candidate": "Assetnote manual/best-dns-wordlist.txt",
        "url": ASSETNOTE_CDN + "manual/best-dns-wordlist.txt",
        "method": "HEAD",
        "related_dataset": "assetnote-wordlists",
        "license": "Apache-2.0 (Assetnote repo)",
        "license_status": "clear",
        "decision": "rejected",
        "reason_code": "oversized+duplicate-coverage",
        "reason": "140.8 MB / 9,996,122 lines would consume most of the 250 MB raw budget and duplicates phase-1 DNS label coverage (SecLists + Assetnote subdomain labels in raw/extras).",
    },
    {
        "probe_id": "assetnote-httparchive-js-2026-02-27",
        "candidate": "Assetnote automated httparchive_js_2026_02_27.txt",
        "url": ASSETNOTE_CDN + "automated/httparchive_js_2026_02_27.txt",
        "method": "HEAD",
        "related_dataset": "assetnote-wordlists",
        "license": "Apache-2.0 (Assetnote repo)",
        "license_status": "clear",
        "decision": "rejected",
        "reason_code": "oversized+lower-signal",
        "reason": "64.7 MB / 3,292,760 lines; would consume ~26% of budget while php/html/aspx/jsp lists already cover file-extension discovery.",
    },
    {
        "probe_id": "assetnote-dot-filenames",
        "candidate": "Assetnote manual/dot_filenames.txt",
        "url": ASSETNOTE_CDN + "manual/dot_filenames.txt",
        "method": "HEAD",
        "related_dataset": "assetnote-wordlists",
        "license": "Apache-2.0 (Assetnote repo)",
        "license_status": "clear",
        "decision": "rejected",
        "reason_code": "oversized+duplicate-coverage",
        "reason": "74.75 MB / 3,191,712 lines; dotfile discovery is covered by smaller UnixDotfiles lists in SecLists/FuzzDB and dirsearch.",
    },
    {
        "probe_id": "assetnote-manual-html",
        "candidate": "Assetnote manual/html.txt",
        "url": ASSETNOTE_CDN + "manual/html.txt",
        "method": "HEAD",
        "related_dataset": "assetnote-wordlists",
        "license": "Apache-2.0 (Assetnote repo)",
        "license_status": "clear",
        "decision": "rejected",
        "reason_code": "oversized+duplicate",
        "reason": "112.9 MB actual (112,913,040 B; index says 107.7mb) / 4,227,526 lines (2020); superseded by the selected 2026 httparchive_html_htm_2026_02_27 list (21,180,954 B).",
    },
    {
        "probe_id": "assetnote-manual-php",
        "candidate": "Assetnote manual/php.txt",
        "url": ASSETNOTE_CDN + "manual/php.txt",
        "method": "HEAD",
        "related_dataset": "assetnote-wordlists",
        "license": "Apache-2.0 (Assetnote repo)",
        "license_status": "clear",
        "decision": "rejected",
        "reason_code": "oversized+duplicate",
        "reason": "85.3 MB actual (85,270,800 B; index says 81.3mb) / 3,174,758 lines (2020); superseded by the selected 2026 httparchive_php_2026_02_27 list (3,437,829 B).",
    },
    {
        "probe_id": "assetnote-manual-xml-filenames",
        "candidate": "Assetnote manual/xml_filenames.txt",
        "url": ASSETNOTE_CDN + "manual/xml_filenames.txt",
        "method": "HEAD",
        "related_dataset": "assetnote-wordlists",
        "license": "Apache-2.0 (Assetnote repo)",
        "license_status": "clear",
        "decision": "rejected",
        "reason_code": "oversized+duplicate",
        "reason": "53.2 MB actual (53,246,555 B; index says 50.8mb) / 2,270,059 lines (2020); superseded by the selected 2026 httparchive_xml_2026_02_27 list (183,497 B).",
    },
    {
        "probe_id": "assetnote-phpmillion",
        "candidate": "Assetnote manual/phpmillion.txt",
        "url": ASSETNOTE_CDN + "manual/phpmillion.txt",
        "method": "HEAD",
        "related_dataset": "assetnote-wordlists",
        "license": "Apache-2.0 (Assetnote repo)",
        "license_status": "clear",
        "decision": "rejected",
        "reason_code": "oversized+duplicate",
        "reason": "57.8 MB actual (57,803,859 B; index says 55.1mb) / 1,000,000 lines (2020); superseded by selected httparchive_php_2026_02_27 list (3,437,829 B).",
    },
    {
        "probe_id": "assetnote-2m-subdomains",
        "candidate": "Assetnote manual/2m-subdomains.txt",
        "url": ASSETNOTE_CDN + "manual/2m-subdomains.txt",
        "method": "HEAD",
        "related_dataset": "assetnote-wordlists",
        "license": "Apache-2.0 (Assetnote repo)",
        "license_status": "clear",
        "decision": "rejected",
        "reason_code": "duplicate-coverage",
        "reason": "29.4 MB actual (29,395,757 B; index says 28.0mb) DNS label list (2020); phase-1 extras already includes the newer 3.24M-label Assetnote HTTP-Archive subdomain list (raw/extras/assetnote-wordlists).",
    },
    {
        "probe_id": "assetnote-httparchive-subdomains-2026-02-27",
        "candidate": "Assetnote automated httparchive_subdomains_2026_02_27.txt",
        "url": ASSETNOTE_CDN + "automated/httparchive_subdomains_2026_02_27.txt",
        "method": "HEAD",
        "related_dataset": "assetnote-wordlists",
        "license": "Apache-2.0 (Assetnote repo)",
        "license_status": "clear",
        "decision": "alternative",
        "reason_code": "already-in-phase1-extras",
        "reason": "Already downloaded byte-identically at raw/extras/assetnote-wordlists/data/automated/httparchive_subdomains_2026_02_27.txt; not duplicated in this pack.",
    },
    {
        "probe_id": "seclists-dirbuster-lowercase-big",
        "candidate": "SecLists DirBuster-2007_directory-list-lowercase-2.3-big.txt",
        "url": SECLISTS_RAW + "Discovery/Web-Content/DirBuster-2007_directory-list-lowercase-2.3-big.txt",
        "method": "HEAD",
        "related_dataset": "seclists-web-content",
        "license": "MIT",
        "license_status": "clear",
        "decision": "rejected",
        "reason_code": "duplicate-lowercase-variant",
        "reason": "13.19 MB lowercase duplicate of the selected DirBuster big list; case variants are preserved in the selected list and dedupe/coverage is handled at normalization.",
    },
    {
        "probe_id": "seclists-passwords-fuzz",
        "candidate": "SecLists Passwords.fuzz.txt",
        "url": SECLISTS_RAW + "Discovery/Web-Content/Passwords.fuzz.txt",
        "method": "HEAD",
        "related_dataset": "seclists-web-content",
        "license": "MIT",
        "license_status": "clear",
        "decision": "excluded_by_scope",
        "reason_code": "credential-origin-list",
        "reason": "Credential/password-focused fuzz list; excluded per task policy (no password/credential lists).",
    },
    {
        "probe_id": "seclists-logins-fuzz",
        "candidate": "SecLists Logins.fuzz.txt",
        "url": SECLISTS_RAW + "Discovery/Web-Content/Logins.fuzz.txt",
        "method": "HEAD",
        "related_dataset": "seclists-web-content",
        "license": "MIT",
        "license_status": "clear",
        "decision": "excluded_by_scope",
        "reason_code": "credential-origin-list",
        "reason": "Login/credential-focused fuzz list; excluded per task policy.",
    },
    {
        "probe_id": "seclists-trickest-magento-all-levels",
        "candidate": "SecLists CMS/trickest-cms-wordlist/magento-all-levels.txt",
        "url": SECLISTS_RAW + "Discovery/Web-Content/CMS/trickest-cms-wordlist/magento-all-levels.txt",
        "method": "HEAD",
        "related_dataset": "seclists-web-content",
        "license": "MIT",
        "license_status": "clear",
        "decision": "rejected",
        "reason_code": "oversized+niche-cms-dump",
        "reason": "18.12 MB for one CMS level dump; the full trickest-cms-wordlist directory is much larger (>150 MB) and duplicates dedicated CMS discovery effort outside this recon pack's budget.",
    },
    {
        "probe_id": "onelistforall-onelistforallmicro",
        "candidate": "six2dez/OneListForAll onelistforallmicro.txt",
        "url": "https://raw.githubusercontent.com/six2dez/OneListForAll/main/onelistforallmicro.txt",
        "method": "HEAD",
        "related_dataset": "onelistforall",
        "license": "none found (repo metadata license=null; no LICENSE file; README has no license statement)",
        "license_status": "missing",
        "decision": "rejected",
        "reason_code": "no-license",
        "reason": "Live file (559,035 B) but no explicit licence grant: GitHub API license=null, raw LICENSE path returns 404, README contains no license section. Aggregated from ~36 upstream repos with heterogeneous licences. Rejected for unclear licensing.",
        "extras": [
            {"label": "repo metadata (GitHub API)", "url": "https://api.github.com/repos/six2dez/OneListForAll", "method": "GET", "json_license": True},
            {"label": "LICENSE path", "url": "https://raw.githubusercontent.com/six2dez/OneListForAll/main/LICENSE", "method": "GET"},
            {"label": "README license mentions", "url": "https://raw.githubusercontent.com/six2dez/OneListForAll/main/README.md", "method": "GET", "license_keyword": True},
        ],
    },
    {
        "probe_id": "onelistforall-onelistforallshort",
        "candidate": "six2dez/OneListForAll onelistforallshort.txt",
        "url": "https://raw.githubusercontent.com/six2dez/OneListForAll/main/onelistforallshort.txt",
        "method": "HEAD",
        "related_dataset": "onelistforall",
        "license": "none found (repo metadata license=null; no LICENSE file; README has no license statement)",
        "license_status": "missing",
        "decision": "rejected",
        "reason_code": "no-license",
        "reason": "Live 38.89 MB aggregate wordlist, but repo has no LICENSE file and GitHub API license=null; rejected for unclear licensing regardless of size.",
    },
    {
        "probe_id": "bowordlist-repo",
        "candidate": "Bo0oM/BoWordlist (GitHub repository)",
        "url": "https://api.github.com/repos/Bo0oM/BoWordlist",
        "method": "GET",
        "related_dataset": "bowordlist",
        "license": "not retrievable (repo 404)",
        "license_status": "not-available",
        "decision": "rejected",
        "reason_code": "gone-404",
        "reason": "BoWordlist repository and raw paths no longer resolve (404 Not Found); GitHub repository search returned 0 results. Cannot verify licence or obtain content.",
        "extras": [
            {"label": "GitHub web page", "url": "https://github.com/Bo0oM/BoWordlist", "method": "GET"},
            {"label": "raw master BoWordlist.txt", "url": "https://raw.githubusercontent.com/Bo0oM/BoWordlist/master/BoWordlist.txt", "method": "HEAD"},
            {"label": "raw main BoWordlist.txt", "url": "https://raw.githubusercontent.com/Bo0oM/BoWordlist/main/BoWordlist.txt", "method": "HEAD"},
        ],
    },
    {
        "probe_id": "api-documentation-wordlist",
        "candidate": "z5jt/API-documentation-Wordlist",
        "url": "https://raw.githubusercontent.com/z5jt/API-documentation-Wordlist/main/API-Documentation-Wordlist/api-documentation-endpoint.txt",
        "method": "HEAD",
        "related_dataset": "api-documentation-wordlist",
        "license": "none found (GitHub API license=null; no LICENSE file)",
        "license_status": "missing",
        "decision": "rejected",
        "reason_code": "no-license",
        "reason": "Live API-documentation endpoint list (98,369 B) but repo metadata license=null and no LICENSE file/licence statement found; rejected for unclear licensing.",
        "extras": [
            {"label": "repo metadata (GitHub API)", "url": "https://api.github.com/repos/z5jt/API-documentation-Wordlist", "method": "GET", "json_license": True},
            {"label": "README license mentions", "url": "https://raw.githubusercontent.com/z5jt/API-documentation-Wordlist/main/README.md", "method": "GET", "license_keyword": True},
        ],
    },
    {
        "probe_id": "leaky-paths",
        "candidate": "ayoubfathi/leaky-paths",
        "url": "https://raw.githubusercontent.com/ayoubfathi/leaky-paths/main/leaky-paths.txt",
        "method": "HEAD",
        "related_dataset": "leaky-paths",
        "license": "none found (GitHub API license=null; no LICENSE file)",
        "license_status": "missing",
        "decision": "rejected",
        "reason_code": "no-license",
        "reason": "Live high-signal path list (40,242 B) but repo metadata license=null and no LICENSE file/licence statement found; rejected for unclear licensing.",
        "extras": [
            {"label": "repo metadata (GitHub API)", "url": "https://api.github.com/repos/ayoubfathi/leaky-paths", "method": "GET", "json_license": True},
            {"label": "README license mentions", "url": "https://raw.githubusercontent.com/ayoubfathi/leaky-paths/main/README.md", "method": "GET", "license_keyword": True},
        ],
    },
    {
        "probe_id": "graphql-root-overall",
        "candidate": "graphql-wordlist root wordlists/overallWordlist.txt",
        "url": "https://raw.githubusercontent.com/Escape-Technologies/graphql-wordlist/main/wordlists/overallWordlist.txt",
        "method": "HEAD",
        "related_dataset": "graphql-wordlist",
        "license": "AGPL-3.0",
        "license_status": "clear",
        "decision": "rejected",
        "reason_code": "oversized-superseded",
        "reason": "19.21 MB single combined list; the 10k and 100k tier category lists (12.8 MB total) are included and supersede it for curated use.",
    },
    {
        "probe_id": "graphql-root-csv",
        "candidate": "graphql-wordlist root wordlists/wordlist.csv",
        "url": "https://raw.githubusercontent.com/Escape-Technologies/graphql-wordlist/main/wordlists/wordlist.csv",
        "method": "HEAD",
        "related_dataset": "graphql-wordlist",
        "license": "AGPL-3.0",
        "license_status": "clear",
        "decision": "rejected",
        "reason_code": "oversized-superseded",
        "reason": "42.15 MB aggregate CSV; tiered TXT lists are included, CSV adds columns not needed for wordlist use.",
    },
    {
        "probe_id": "wappalyzer-original-repo",
        "candidate": "wappalyzer/wappalyzer original repository",
        "url": "https://api.github.com/repos/wappalyzer/wappalyzer",
        "method": "GET",
        "related_dataset": "webappanalyzer",
        "license": "not retrievable (404; original project went private)",
        "license_status": "not-available",
        "decision": "rejected",
        "reason_code": "gone-private",
        "reason": "Original Wappalyzer repository returns 404 (went private in August 2023, per enthec/webappanalyzer README). The maintained enthec/webappanalyzer continuation (GPL-3.0) is collected instead.",
        "extras": [
            {"label": "original technologies.json raw path", "url": "https://raw.githubusercontent.com/wappalyzer/wappalyzer/master/src/technologies.json", "method": "HEAD"},
        ],
    },
    {
        "probe_id": "wappalyzer-official-api",
        "candidate": "Wappalyzer official technology API (api.wappalyzer.com/v2/technologies/)",
        "url": "https://api.wappalyzer.com/v2/technologies/",
        "method": "GET",
        "related_dataset": "webappanalyzer",
        "license": "proprietary/service terms; no open redistribution licence found",
        "license_status": "unclear-or-service-gated",
        "decision": "rejected",
        "reason_code": "gated+license-unclear",
        "reason": "GET returned ~1.5 MB JSON anonymously, but the response advertises x-api-key/authorization/payment headers, HEAD returns 403, and no explicit open-data redistribution licence was found. Not downloaded; enthec/webappanalyzer (GPL-3.0) is used instead.",
        "extras": [
            {"label": "HEAD (API gate behaviour)", "url": "https://api.wappalyzer.com/v2/technologies/", "method": "HEAD"},
        ],
    },
    {
        "probe_id": "httpx-standalone-tech-db",
        "candidate": "projectdiscovery/httpx standalone tech data (common/httpx/tech.go)",
        "url": "https://raw.githubusercontent.com/projectdiscovery/httpx/dev/common/httpx/tech.go",
        "method": "HEAD",
        "related_dataset": "httpx-deps",
        "license": "MIT",
        "license_status": "clear",
        "decision": "alternative",
        "reason_code": "no-standalone-db",
        "reason": "404: httpx has no standalone technology database. Its go.mod pins wappalyzergo v0.3.14 and cdncheck v1.4.0, so those two databases (both collected) are the httpx tech data.",
    },
    {
        "probe_id": "fuzzdb-excluded-directories",
        "candidate": "FuzzDB attack/, web-backdoors/, wordlists-user-passwd/",
        "url": "https://github.com/fuzzdb-project/fuzzdb/tree/master/discovery",
        "method": "HEAD",
        "related_dataset": "fuzzdb-discovery",
        "license": "mixed (see _copyright.txt)",
        "license_status": "clear-but-scope-excluded",
        "decision": "excluded_by_scope",
        "reason_code": "payload-or-credential-corpus",
        "reason": "The FuzzDB discovery selection is limited to non-backdoor predictable-filepaths, extensions, methods/URI schemes; attack payloads, web backdoors and username/password lists are excluded by task policy.",
    },
]


# ---------------------------------------------------------------------------
# Generic helpers
# ---------------------------------------------------------------------------
def utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def write_json(path: Path, obj) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(obj, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    tmp.replace(path)


def gzip_bytes(data: bytes) -> bytes:
    # Deterministic gzip (mtime=0) so repeated runs produce identical bytes.
    return gzip.compress(data, compresslevel=9, mtime=0)


def write_gz_text(path: Path, lines) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    blob = ("\n".join(lines) + "\n").encode("utf-8") if lines else b""
    gz = gzip_bytes(blob)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_bytes(gz)
    tmp.replace(path)
    return sha256_bytes(gz)


def write_gz_bytes(path: Path, blob: bytes) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    gz = gzip_bytes(blob)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_bytes(gz)
    tmp.replace(path)
    return sha256_bytes(gz)


def read_gz_text(path: Path) -> str:
    return gzip.decompress(path.read_bytes()).decode("utf-8")


def http_request(url: str, method: str = "GET", attempts: int = 4, timeout: int = 180) -> dict:
    """Small stdlib HTTP helper.  Returns status/headers/body/final_url."""
    last_error = None
    for attempt in range(attempts):
        start = utc_now()
        try:
            req = urllib.request.Request(url, method=method, headers={"User-Agent": UA, "Accept": "*/*"})
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                body = resp.read() if method != "HEAD" else b""
                headers = {k.lower(): v for k, v in resp.headers.items()}
                return {
                    "status": resp.status,
                    "headers": headers,
                    "body": body,
                    "final_url": resp.geturl(),
                    "request_started_at_utc": start,
                    "completed_at_utc": utc_now(),
                    "error": None,
                }
        except urllib.error.HTTPError as e:
            headers = {k.lower(): v for k, v in e.headers.items()}
            if e.code in (429, 500, 502, 503, 504) and attempt < attempts - 1:
                last_error = e
                time.sleep(1.5 + attempt)
                continue
            try:
                body = e.read() if method != "HEAD" else b""
            except Exception:
                body = b""
            return {
                "status": e.code,
                "headers": headers,
                "body": body,
                "final_url": e.geturl() if hasattr(e, "geturl") else url,
                "request_started_at_utc": start,
                "completed_at_utc": utc_now(),
                "error": None,
            }
        except (urllib.error.URLError, TimeoutError, ConnectionError, OSError) as e:
            last_error = e
            if attempt < attempts - 1:
                time.sleep(1.5 + attempt)
                continue
            return {
                "status": None,
                "headers": {},
                "body": b"",
                "final_url": url,
                "request_started_at_utc": start,
                "completed_at_utc": utc_now(),
                "error": repr(e),
            }
    return {"status": None, "headers": {}, "body": b"", "final_url": url,
            "request_started_at_utc": utc_now(), "completed_at_utc": utc_now(),
            "error": repr(last_error)}


def _header_int(headers: dict, key: str):
    v = headers.get(key)
    if v is None:
        return None
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def _http_date_to_utc(value):
    if not value:
        return None
    try:
        d = email.utils.parsedate_to_datetime(value)
        if d.tzinfo is None:
            d = d.replace(tzinfo=dt.timezone.utc)
        return d.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except Exception:
        return None


# ---------------------------------------------------------------------------
# Raw download / provenance
# ---------------------------------------------------------------------------
def build_record_from_response(spec: dict, result: dict, body: bytes, start_utc: str, end_utc: str) -> dict:
    headers = result.get("headers", {})
    dataset = spec["dataset"]
    ds = DATASETS[dataset]
    clh = _header_int(headers, "content-length")
    return {
        "dataset": dataset,
        "path": f"{dataset}/{spec['rel_path']}",
        "rel_path": spec["rel_path"],
        "url": spec["url"],
        "final_url": result.get("final_url", spec["url"]),
        "http_status": result.get("status"),
        "bytes": len(body),
        "sha256": sha256_bytes(body),
        "content_type": headers.get("content-type"),
        "content_length_header": clh,
        "content_length_matches": (clh == len(body)) if clh is not None else None,
        "etag": headers.get("etag"),
        "last_modified": headers.get("last-modified"),
        "last_modified_utc": _http_date_to_utc(headers.get("last-modified")),
        "request_started_at_utc": start_utc,
        "fetched_at_utc": end_utc,
        "license": ds["license"],
        "license_url": ds["license_url"],
        "role": spec["role"],
        "primary": bool(spec.get("primary")),
    }


def load_provenance_jsonl(path: Path) -> dict:
    out = {}
    if not path.exists():
        return out
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            continue
        out[rec.get("path", "")] = rec
    return out


def fetch_all_raw(refresh: bool) -> tuple[list[dict], dict]:
    RAW_DIR.mkdir(parents=True, exist_ok=True)
    existing = {} if refresh else load_provenance_jsonl(PROV_JSONL)
    records: list[dict] = []
    fetched = 0
    reused = 0
    for spec in RAW_SPECS:
        ds = spec["dataset"]
        rel = spec["rel_path"]
        raw_path = RAW_DIR / ds / rel
        key = f"{ds}/{rel}"
        rec = existing.get(key)
        if rec and raw_path.exists():
            # Verify the cached raw file is exactly what provenance says.
            if raw_path.stat().st_size == rec.get("bytes") and sha256_file(raw_path) == rec.get("sha256"):
                rec["role"] = spec["role"]
                rec["primary"] = bool(spec.get("primary"))
                records.append(rec)
                reused += 1
                continue
        raw_path.parent.mkdir(parents=True, exist_ok=True)
        print(f"  fetch {key} ({spec['url']}) ...", flush=True)
        res = http_request(spec["url"], "GET")
        status = res.get("status")
        if status != 200:
            raise RuntimeError(f"download failed for {key}: HTTP {status} {res.get('error')} ({spec['url']})")
        body = res.get("body", b"")
        if len(body) == 0:
            raise RuntimeError(f"download returned empty body for {key}: {spec['url']}")
        tmp = raw_path.with_name(raw_path.name + ".part")
        tmp.write_bytes(body)
        tmp.replace(raw_path)
        rec = build_record_from_response(spec, res, body,
                                         res["request_started_at_utc"], res["completed_at_utc"])
        records.append(rec)
        fetched += 1
    print(f"  raw files: {len(records)} total, {fetched} fetched, {reused} reused", flush=True)

    # Aggregate provenance.jsonl (one JSON object per raw file)
    lines = [json.dumps(r, ensure_ascii=False, sort_keys=True) for r in records]
    tmp = PROV_JSONL.with_suffix(".jsonl.tmp")
    tmp.write_text("\n".join(lines) + "\n", encoding="utf-8")
    tmp.replace(PROV_JSONL)

    # Per-dataset PROVENANCE.json sidecars
    by_ds: dict[str, list[dict]] = defaultdict(list)
    for r in records:
        by_ds[r["dataset"]].append(r)
    now = utc_now()
    for ds_key, ds_meta in DATASETS.items():
        files = sorted(by_ds.get(ds_key, []), key=lambda r: r["rel_path"])
        sidecar = {
            "dataset": ds_key,
            "title": ds_meta["title"],
            "homepage": ds_meta["homepage"],
            "license": ds_meta["license"],
            "license_url": ds_meta["license_url"],
            "license_evidence": ds_meta["license_evidence"],
            "why": ds_meta["why"],
            "generated_at_utc": now,
            "file_count": len(files),
            "total_bytes": sum(r["bytes"] for r in files),
            "files": files,
        }
        write_json(RAW_DIR / ds_key / "PROVENANCE.json", sidecar)

    payload_bytes = sum(r["bytes"] for r in records)
    ds_summary = {}
    for ds_key in DATASETS:
        files = by_ds.get(ds_key, [])
        ds_summary[ds_key] = {
            "title": DATASETS[ds_key]["title"],
            "license": DATASETS[ds_key]["license"],
            "license_url": DATASETS[ds_key]["license_url"],
            "file_count": len(files),
            "bytes": sum(r["bytes"] for r in files),
            "primary_files": [r["path"] for r in files if r.get("primary")],
        }
    agg = {
        "schema_version": 1,
        "name": "recon-dataset/deep-wordlists",
        "generated_at_utc": now,
        "raw_path": "raw/deep-wordlists",
        "raw_budget_bytes": RAW_BUDGET_BYTES,
        "payload_files": len(records),
        "payload_bytes": payload_bytes,
        "datasets": ds_summary,
        "license_evidence": {k: DATASETS[k]["license_evidence"] for k in DATASETS},
        "provenance": "raw/deep-wordlists/provenance.jsonl",
        "probes": "raw/deep-wordlists/probes.jsonl",
    }
    write_json(RAW_DIR / "PROVENANCE.json", agg)
    return records, agg


# ---------------------------------------------------------------------------
# Probes
# ---------------------------------------------------------------------------
def _probe_extra(extra: dict) -> dict:
    res = http_request(extra["url"], extra.get("method", "GET"), attempts=3, timeout=60)
    status = res.get("status")
    headers = res.get("headers", {})
    body = res.get("body", b"")
    out = {
        "label": extra.get("label", extra["url"]),
        "url": extra["url"],
        "method": extra.get("method", "GET"),
        "http_status": status,
        "content_length_header": _header_int(headers, "content-length"),
        "content_type": headers.get("content-type"),
        "final_url": res.get("final_url"),
        "probed_at_utc": utc_now(),
    }
    if status is None:
        out["error"] = res.get("error")
    if extra.get("json_license"):
        try:
            j = json.loads(body.decode("utf-8"))
            lic = j.get("license")
            out["license_spdx"] = (lic or {}).get("spdx_id") if isinstance(lic, dict) else None
            out["license_present"] = bool(lic)
            out["default_branch"] = j.get("default_branch")
            out["repo_size_kb"] = j.get("size")
            out["archived"] = j.get("archived")
            if isinstance(j, dict) and "message" in j:
                out["api_message"] = j["message"]
        except Exception:
            out["license_spdx"] = None
            out["license_present"] = None
    if extra.get("license_keyword"):
        txt = body.decode("utf-8", errors="replace")
        out["license_keyword_mentions"] = len(re.findall(r"licen[cs]e", txt, re.I))
    return out


def run_probes() -> list[dict]:
    probes = []
    for ps in PROBE_SPECS:
        res = http_request(ps["url"], ps.get("method", "HEAD"), attempts=3, timeout=60)
        headers = res.get("headers", {})
        rec = {
            "probe_id": ps["probe_id"],
            "candidate": ps["candidate"],
            "url": ps["url"],
            "request_method": ps.get("method", "HEAD"),
            "http_status": res.get("status"),
            "content_length_header": _header_int(headers, "content-length"),
            "content_type": headers.get("content-type"),
            "etag": headers.get("etag"),
            "last_modified": headers.get("last-modified"),
            "final_url": res.get("final_url"),
            "probed_at_utc": utc_now(),
            "related_dataset": ps.get("related_dataset"),
            "license": ps.get("license"),
            "license_status": ps.get("license_status"),
            "decision": ps.get("decision"),
            "reason_code": ps.get("reason_code"),
            "reason": ps.get("reason"),
        }
        if res.get("status") is None:
            rec["error"] = res.get("error")
        if ps.get("extras"):
            rec["extra_probes"] = [_probe_extra(ex) for ex in ps["extras"]]
        probes.append(rec)
        print(f"  probe {ps['probe_id']}: HTTP {rec['http_status']} size={rec['content_length_header']}", flush=True)
        time.sleep(0.15)
    lines = [json.dumps(r, ensure_ascii=False, sort_keys=True) for r in probes]
    tmp = PROBES_JSONL.with_suffix(".jsonl.tmp")
    tmp.write_text("\n".join(lines) + "\n", encoding="utf-8")
    tmp.replace(PROBES_JSONL)
    return probes


def load_probes() -> list[dict]:
    if not PROBES_JSONL.exists():
        return []
    out = []
    for line in PROBES_JSONL.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            out.append(json.loads(line))
    return out


# ---------------------------------------------------------------------------
# Normalization helpers
# ---------------------------------------------------------------------------
def _as_str_list(value) -> list[str]:
    """Coerce wappalyzer-style metadata values to a list of strings."""
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        return [str(k) for k in value.keys()]
    if isinstance(value, (list, tuple, set)):
        out = []
        for x in value:
            if isinstance(x, str):
                out.append(x)
            elif isinstance(x, dict):
                # Some requires entries may be dicts; keep stable compact representation.
                for k in x.keys():
                    out.append(str(k))
            else:
                out.append(str(x))
        return out
    return [str(value)]


def _unique_sorted(values) -> list:
    try:
        return sorted(set(values))
    except TypeError:
        return sorted(set(map(str, values)))


def normalize_label(raw_line: str):
    """Return (label, drop_reason).  A label is stripped, slash-normalised and control-character-free.

    Internal spaces are preserved: the SecLists DirBuster big list (and a few other reconnaissance lists)
    contains legitimate human-readable directory names such as 'video games'.  Control characters are
    dropped (the Assetnote parameter list contains a few binary-junk lines).
    """
    s = raw_line.strip()
    if not s:
        return None, "blank"
    if s.startswith("#"):
        return None, "comment"
    # remove UTF-8 BOM if present after whitespace stripping (rare)
    if s.startswith("\ufeff"):
        s = s.lstrip("\ufeff")
    t = s.strip("/")
    if not t:
        return None, "slash_only"
    if len(t) > 4096:
        return None, "too_long"
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in t):
        return None, "control_character"
    return t, None


def _assetnote_metadata_counts() -> dict:
    """Map Assetnote filename -> metadata line count from cached indexes (for verification notes)."""
    out = {}
    for rel in ["assetnote-wordlists/data/automated.json", "assetnote-wordlists/data/manual.json"]:
        p = RAW_DIR / rel
        if not p.exists():
            continue
        try:
            doc = json.loads(p.read_text(encoding="utf-8"))
        except Exception:
            continue
        for item in doc.get("data", []):
            fn = item.get("Filename")
            lc = item.get("Line Count")
            if fn and isinstance(lc, int):
                out[fn] = lc
    return out


def parse_wordlist_source(spec: dict, raw_path: Path) -> tuple[dict, set]:
    data = raw_path.read_bytes()
    text = data.decode("utf-8-sig", errors="replace")
    lines = text.splitlines()
    counts = Counter()
    labels = set()
    accepted = 0
    max_len = 0
    for line in lines:
        token, why = normalize_label(line)
        if why:
            counts[why] += 1
            continue
        accepted += 1
        labels.add(token)
        if len(token) > max_len:
            max_len = len(token)
    stats = {
        "dataset": spec["dataset"],
        "path": f"{spec['dataset']}/{spec['rel_path']}",
        "rel_path": spec["rel_path"],
        "categories": list(spec["categories"]),
        "raw_bytes": len(data),
        "raw_lines": len(lines),
        "accepted_label_lines": accepted,
        "unique_labels": len(labels),
        "unique_labels_casefold": len({t.casefold() for t in labels}),
        "duplicate_label_lines": accepted - len(labels),
        "blank_lines": counts.get("blank", 0),
        "comment_lines": counts.get("comment", 0),
        "slash_only_lines": counts.get("slash_only", 0),
        "control_character_lines": counts.get("control_character", 0),
        "too_long_lines": counts.get("too_long", 0),
        "max_label_len": max_len,
        "sample": heapq.nsmallest(3, labels),
    }
    return stats, labels


def norm_wordlists(records: list[dict]) -> tuple[dict, dict]:
    """Normalize all wordlist raw files into per-category deduped gz files + stats."""
    prov_by_path = {r["path"]: r for r in records}
    categories: dict[str, set] = {}
    cat_sources: dict[str, list[str]] = defaultdict(list)
    source_stats = []
    all_labels: set = set()
    totals = Counter()
    metadata_counts = _assetnote_metadata_counts()

    for spec in RAW_SPECS:
        if not spec.get("categories"):
            continue
        path_key = f"{spec['dataset']}/{spec['rel_path']}"
        raw_path = RAW_DIR / spec["dataset"] / spec["rel_path"]
        st, labels = parse_wordlist_source(spec, raw_path)
        prov = prov_by_path.get(path_key, {})
        st["sha256"] = prov.get("sha256")
        st["url"] = spec["url"]
        # Record Assetnote index metadata comparison where a filename matches.
        if spec["dataset"] == "assetnote-wordlists":
            fn = spec["rel_path"].rsplit("/", 1)[-1]
            if fn in metadata_counts:
                st["assetnote_metadata_line_count"] = metadata_counts[fn]
                st["assetnote_metadata_line_count_delta"] = st["raw_lines"] - metadata_counts[fn]
        for cat in spec["categories"]:
            categories.setdefault(cat, set()).update(labels)
            cat_sources[cat].append(path_key)
        all_labels.update(labels)
        totals["raw_lines"] += st["raw_lines"]
        totals["accepted_label_lines"] += st["accepted_label_lines"]
        totals["source_unique_labels"] += st["unique_labels"]
        totals["blank_lines"] += st["blank_lines"]
        totals["comment_lines"] += st["comment_lines"]
        totals["slash_only_lines"] += st["slash_only_lines"]
        totals["control_character_lines"] += st["control_character_lines"]
        totals["too_long_lines"] += st["too_long_lines"]
        totals["sources"] += 1
        source_stats.append(st)
        del labels

    WL_DIR = NORM_DIR / "wordlists"
    WL_DIR.mkdir(parents=True, exist_ok=True)
    cat_stats = {}
    for cat in sorted(categories):
        vals = sorted(categories[cat])
        out_path = WL_DIR / f"{cat}.txt.gz"
        digest = write_gz_text(out_path, vals)
        blob = out_path.read_bytes()
        cat_stats[cat] = {
            "sources": len(cat_sources[cat]),
            "accepted_label_lines": sum(s["accepted_label_lines"] for s in source_stats if cat in s["categories"]),
            "unique_labels": len(vals),
            "unique_labels_casefold": len({t.casefold() for t in vals}),
            "bytes_gz": len(blob),
            "sha256": digest,
            "output": f"normalized/deep-wordlists/wordlists/{cat}.txt.gz",
            "sample": vals[:5],
        }

    all_vals = sorted(all_labels)
    all_path = WL_DIR / "all_labels.txt.gz"
    all_sha = write_gz_text(all_path, all_vals)
    all_blob = all_path.read_bytes()
    union_casefold = len({t.casefold() for t in all_labels})

    # Pairwise category overlap (helps interpret category totals; categories share tokens).
    overlap = {}
    cat_names = sorted(categories)
    for i, a in enumerate(cat_names):
        for b in cat_names[i + 1:]:
            inter = len(categories[a] & categories[b])
            if inter:
                overlap[f"{a}|{b}"] = inter

    stats = {
        "generated_at_utc": utc_now(),
        "normalization": {
            "label_rules": [
                "decode UTF-8 with replacement, text.splitlines()",
                "strip surrounding whitespace; skip blank lines",
                "skip lines whose stripped form starts with '#'",
                "strip leading and trailing '/' (slash-only entries dropped)",
                "drop labels containing whitespace or control characters; drop labels >4096 chars",
                "dedupe exact (case-sensitive); casefold counts reported separately",
                "do not alter case, query strings, percent-encoding or internal slashes",
            ],
            "gzip": "deterministic gzip.compress(..., mtime=0, compresslevel=9); sorted ascending by Python default string order",
        },
        "totals": dict(totals),
        "union": {
            "unique_labels": len(all_labels),
            "unique_labels_casefold": union_casefold,
            "bytes_gz": len(all_blob),
            "sha256": all_sha,
            "output": "normalized/deep-wordlists/wordlists/all_labels.txt.gz",
            "category_sum_unique_overlap_note": "category uniques overlap; union is deduped across all wordlist sources",
        },
        "categories": cat_stats,
        "category_pairwise_overlap": overlap,
        "sources": source_stats,
    }
    write_json(NORM_DIR / "wordlist_stats.json", stats)
    return stats, {"category_sets": categories, "all": all_labels, "all_sha": all_sha}


# ---------------------------------------------------------------------------
# Fingerprint normalization
# ---------------------------------------------------------------------------
META_KEYS = {
    "cats", "description", "website", "icon", "implies", "requires", "excludes", "oss", "saas",
    "pricing", "precise", "cpe", "requiresCategory", "groups", "name",
}
WAF_METHODS = ["matchHeader", "matchCookie", "matchContent", "matchStatus", "matchReason"]
WHATS_CATEGORY_MAP = {"cdn": "CDN", "waf": "WAF", "cloud": "Cloud", "common": "CNAME"}


def _merge_key(source: str, name: str) -> str:
    n = name.strip()
    if source == "wafw00f":
        n = re.sub(r"\s*\([^()]*\)\s*$", "", n).strip()
    n = re.sub(r"\s+", " ", n)
    return n.casefold()


def _put_payload(rec: dict, source: str, payload: dict) -> None:
    existing = rec["signatures"].get(source)
    if existing is None:
        rec["signatures"][source] = payload
    elif isinstance(existing, list):
        existing.append(payload)
    else:
        rec["signatures"][source] = [existing, payload]


def _union_unique(target: list, values) -> None:
    for v in values:
        if v and v not in target:
            target.append(v)


def _fp_record(records: dict, source: str, raw_name: str, categories=None, description=None, website=None,
               implies=None, requires=None, excludes=None, cpe=None, flags=None,
               signature_types=None, signature_count=0, payload=None) -> dict:
    key = _merge_key(source, raw_name)
    rec = records.get(key)
    if rec is None:
        rec = {
            "key": key,
            "name": raw_name.strip(),
            "name_variants": [],
            "sources": [],
            "categories": [],
            "description": None,
            "website": None,
            "implies": [],
            "requires": [],
            "excludes": [],
            "cpe": [],
            "flags": {},
            "signature_types": [],
            "signature_count": 0,
            "signatures": {},
        }
        records[key] = rec
    nm = raw_name.strip()
    if nm not in rec["name_variants"]:
        rec["name_variants"].append(nm)
    if source not in rec["sources"]:
        rec["sources"].append(source)
    for c in (categories or []):
        if c and c not in rec["categories"]:
            rec["categories"].append(c)
    if description and not rec["description"]:
        rec["description"] = description
    if website and not rec["website"]:
        rec["website"] = website
    _union_unique(rec["implies"], implies or [])
    _union_unique(rec["requires"], requires or [])
    _union_unique(rec["excludes"], excludes or [])
    _union_unique(rec["cpe"], cpe or [])
    for k, v in (flags or {}).items():
        if v is True:
            rec["flags"][k] = True
    for t in (signature_types or []):
        if t not in rec["signature_types"]:
            rec["signature_types"].append(t)
    rec["signature_count"] += int(signature_count)
    if payload is not None:
        _put_payload(rec, source, payload)
    return rec


def _sig_entry_count(v) -> int:
    if isinstance(v, (list, dict)):
        return len(v)
    if isinstance(v, str):
        return 1 if v != "" else 0
    if isinstance(v, (int, float, bool)):
        return 1
    return 0


def _detection_parts(rec: dict) -> tuple[dict, list[str]]:
    det = {k: v for k, v in rec.items() if k not in META_KEYS and v not in (None, "", [], {})}
    types = sorted(k for k, v in det.items() if _sig_entry_count(v) > 0)
    return det, types


def _resolve_cats(ids, cats_map: dict) -> tuple[list[str], list[str], int]:
    names: list[str] = []
    unknown: list[str] = []
    count = 0
    for cid in ids or []:
        count += 1
        c = cats_map.get(str(cid))
        if c and isinstance(c, dict) and c.get("name"):
            names.append(str(c["name"]))
        else:
            unknown.append(str(cid))
    return _unique_sorted(names), _unique_sorted(unknown), count


def _parse_whatweb_plugin(text: str, rel_file: str) -> dict:
    def first(rx):
        m = re.search(rx, text, re.M)
        return (m.group(1) or m.group(2)) if m else None

    name = first(r'^\s*name\s+(?:"([^"\n]+)"|\'([^\'\n]+)\')')
    version = first(r'^\s*version\s+(?:"([^"\n]+)"|\'([^\'\n]+)\')')
    description = first(r'^\s*description\s+(?:"([^"\n]+)"|\'([^\'\n]+)\')')
    website = first(r'^\s*website\s+(?:"([^"\n]+)"|\'([^\'\n]+)\')')
    key_counts = Counter(re.findall(r":([a-zA-Z_][a-zA-Z0-9_]*)\s*=>", text))
    metadata_keys = {"name", "certainty", "string"}
    indicator_counts = {k: v for k, v in sorted(key_counts.items()) if k not in metadata_keys}
    indicator_total = sum(indicator_counts.values())
    return {
        "name": name,
        "plugin_file": rel_file,
        "version": version,
        "description": description,
        "website": website,
        "indicator_counts": indicator_counts,
        "indicator_total": indicator_total,
        "has_matches_block": bool(re.search(r"^\s*matches\s*\[", text, re.M)),
        "has_passive": bool(re.search(r"^\s*passive\s+do\b", text, re.M)),
        "has_aggressive": bool(re.search(r"^\s*aggressive\s+do\b", text, re.M)),
    }


def _parse_wafw00f_plugin(src: str, rel_file: str) -> dict:
    tree = ast.parse(src)
    name = None
    for node in tree.body:
        if isinstance(node, ast.Assign):
            for t in node.targets:
                if isinstance(t, ast.Name) and t.id == "NAME":
                    try:
                        name = ast.literal_eval(node.value)
                    except Exception:
                        name = None
    sig = {"headers": [], "cookies": [], "content": [], "status": [], "reason": []}
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in WAF_METHODS:
            if not node.args:
                continue
            try:
                val = ast.literal_eval(node.args[0])
            except Exception:
                val = ast.unparse(node.args[0]) if hasattr(ast, "unparse") else str(node.args[0])
            m = node.func.attr
            if m == "matchHeader":
                if isinstance(val, (tuple, list)):
                    vals = [str(x) for x in val]
                    sig["headers"].append(vals)
                else:
                    sig["headers"].append([str(val)])
            elif m == "matchCookie":
                sig["cookies"].append(str(val))
            elif m == "matchContent":
                sig["content"].append(str(val))
            elif m == "matchStatus":
                sig["status"].append(int(val) if isinstance(val, int) else str(val))
            elif m == "matchReason":
                sig["reason"].append(str(val))
    def dedupe_list(seq):
        seen = set(); out = []
        for x in seq:
            k = json.dumps(x, sort_keys=True) if isinstance(x, (list, dict)) else str(x)
            if k not in seen:
                seen.add(k); out.append(x)
        return out
    for k in sig:
        sig[k] = dedupe_list(sig[k])
    total = sum(len(v) for v in sig.values())
    return {
        "name": name,
        "plugin_file": rel_file,
        "signatures": sig,
        "signature_count": total,
    }


def _count_cidr_entries(role_values: list[str]) -> tuple[int, int]:
    valid = invalid = 0
    for v in role_values:
        try:
            ipaddress.ip_network(v, strict=False)
            valid += 1
        except Exception:
            invalid += 1
    return valid, invalid


def normalize_fingerprints(records: list[dict]) -> tuple[dict, dict]:
    raw = RAW_DIR
    fp_records: dict[str, dict] = {}
    source_stats: dict[str, dict] = {}

    # ---- webappanalyzer (GPL-3.0) ----
    wa_root = raw / "webappanalyzer"
    wa_cats_doc = json.loads((wa_root / "src/categories.json").read_text(encoding="utf-8"))
    wa_groups_doc = json.loads((wa_root / "src/groups.json").read_text(encoding="utf-8"))
    wa_cats_map = {str(k): v for k, v in wa_cats_doc.items()}
    wa_counts = Counter()
    wa_unknown_cats = Counter()
    wa_techs = 0
    wa_sig_total = 0
    wa_sig_types = Counter()
    for letter in ["_"] + [chr(c) for c in range(ord("a"), ord("z") + 1)]:
        p = wa_root / "src/technologies" / f"{letter}.json"
        data = json.loads(p.read_text(encoding="utf-8"))
        for name, rec in data.items():
            if not isinstance(rec, dict):
                continue
            wa_techs += 1
            det, types = _detection_parts(rec)
            cnt = sum(_sig_entry_count(v) for v in det.values())
            wa_sig_total += cnt
            wa_sig_types.update(types)
            cat_names, unknown, _ = _resolve_cats(rec.get("cats", []), wa_cats_map)
            wa_unknown_cats.update(unknown)
            _fp_record(
                fp_records, "webappanalyzer", name,
                categories=cat_names,
                description=rec.get("description"),
                website=rec.get("website"),
                implies=_as_str_list(rec.get("implies")),
                requires=_as_str_list(rec.get("requires")),
                excludes=_as_str_list(rec.get("excludes")),
                cpe=_as_str_list(rec.get("cpe")),
                flags={k: True for k in ("oss", "saas") if rec.get(k) is True},
                signature_types=types,
                signature_count=cnt,
                payload={"category_ids": list(rec.get("cats", [])),
                         "categories": cat_names,
                         "signatures": det},
            )
    source_stats["webappanalyzer"] = {
        "license": "GPL-3.0",
        "technology_files": 27,
        "technologies": wa_techs,
        "categories_defined": len(wa_cats_map),
        "groups_defined": len(wa_groups_doc),
        "signature_entries": wa_sig_total,
        "signature_type_counts": dict(sorted(wa_sig_types.items())),
        "unknown_category_ids": dict(wa_unknown_cats),
        "techs_with_categories": sum(1 for r in fp_records.values() if "webappanalyzer" in r["sources"] and r["categories"]),
    }

    # ---- wappalyzergo (MIT) ----
    wz_root = raw / "wappalyzergo"
    wz_doc = json.loads((wz_root / "fingerprints_data.json").read_text(encoding="utf-8"))
    wz_cats_doc = json.loads((wz_root / "categories_data.json").read_text(encoding="utf-8"))
    wz_cats_map = {str(k): v for k, v in wz_cats_doc.items()}
    wz_apps = wz_doc.get("apps", {})
    wz_sig_total = 0
    wz_sig_types = Counter()
    wz_unknown = Counter()
    wz_zero_sig = 0
    for name, rec in wz_apps.items():
        if not isinstance(rec, dict):
            continue
        det, types = _detection_parts(rec)
        cnt = sum(_sig_entry_count(v) for v in det.values())
        wz_sig_total += cnt
        if cnt == 0:
            wz_zero_sig += 1
        wz_sig_types.update(types)
        cat_names, unknown, _ = _resolve_cats(rec.get("cats", []), wz_cats_map)
        wz_unknown.update(unknown)
        _fp_record(
            fp_records, "wappalyzergo", name,
            categories=cat_names,
            description=rec.get("description"),
            website=rec.get("website"),
            implies=_as_str_list(rec.get("implies")),
            requires=_as_str_list(rec.get("requires")),
            excludes=_as_str_list(rec.get("excludes")),
            cpe=_as_str_list(rec.get("cpe")),
            flags={k: True for k in ("oss", "saas") if rec.get(k) is True},
            signature_types=types,
            signature_count=cnt,
            payload={"category_ids": list(rec.get("cats", [])),
                     "categories": cat_names,
                     "signatures": det},
        )
    source_stats["wappalyzergo"] = {
        "license": "MIT",
        "apps": len(wz_apps),
        "categories_defined": len(wz_cats_map),
        "signature_entries": wz_sig_total,
        "signature_type_counts": dict(sorted(wz_sig_types.items())),
        "apps_without_detection_signatures": wz_zero_sig,
        "unknown_category_ids": dict(wz_unknown),
    }

    # ---- WhatWeb (GPL-2.0) ----
    whatweb_tarball = raw / "whatweb/whatweb-master.tar.gz"
    ww_plugins = 0
    ww_disabled = 0
    ww_sig_total = 0
    ww_key_counts = Counter()
    ww_missing_fields = Counter()
    ww_pairs_count = 0
    ww_pairs_counted = 0
    ww_tar_members = 0
    with tarfile.open(whatweb_tarball, "r:gz") as tf:
        members = [m for m in tf.getmembers() if m.isfile()]
        ww_tar_members = len(members)
        for m in sorted(members, key=lambda x: x.name):
            n = m.name
            if "/plugins-disabled/" in n and n.endswith(".rb"):
                ww_disabled += 1
                continue
            if "/plugins/" not in n or not n.endswith(".rb"):
                continue
            # only direct plugins/ files (active)
            if not re.match(r"^WhatWeb-master/plugins/[^/]+\.rb$", n):
                continue
            src = tf.extractfile(m).read().decode("utf-8", errors="replace")
            parsed = _parse_whatweb_plugin(src, n)
            if not parsed["name"]:
                ww_missing_fields["name"] += 1
                continue
            ww_plugins += 1
            for fld in ("version", "description", "website"):
                if not parsed[fld]:
                    ww_missing_fields[fld] += 1
            if not parsed["has_matches_block"]:
                ww_missing_fields["matches_block"] += 1
            ww_sig_total += parsed["indicator_total"]
            ww_key_counts.update(parsed["indicator_counts"])
            ww_pairs_count += 1
            _fp_record(
                fp_records, "whatweb", parsed["name"],
                description=parsed["description"],
                website=parsed["website"],
                signature_types=sorted(parsed["indicator_counts"].keys()),
                signature_count=parsed["indicator_total"],
                payload={
                    "plugin_file": parsed["plugin_file"],
                    "version": parsed["version"],
                    "indicator_counts": parsed["indicator_counts"],
                    "indicator_total": parsed["indicator_total"],
                    "has_matches_block": parsed["has_matches_block"],
                    "has_passive": parsed["has_passive"],
                    "has_aggressive": parsed["has_aggressive"],
                },
            )
            ww_pairs_counted += 1
    source_stats["whatweb"] = {
        "license": "GPL-2.0",
        "tarball": "raw/deep-wordlists/whatweb/whatweb-master.tar.gz",
        "tar_files_total": ww_tar_members,
        "active_plugins_indexed": ww_plugins,
        "plugins_disabled_not_indexed": ww_disabled,
        "missing_fields": dict(ww_missing_fields),
        "signature_entries": ww_sig_total,
        "signature_key_counts": dict(sorted(ww_key_counts.items())),
        "signature_definition": "counts of Ruby ':key=>' literals in active plugin files excluding :name/:certainty/:string",
    }

    # ---- wafw00f (BSD-3-Clause) ----
    waf_tarball = raw / "wafw00f/wafw00f-master.tar.gz"
    waf_plugins = 0
    waf_call_counts = Counter()
    waf_sig_total = 0
    waf_parse_errors = []
    with tarfile.open(waf_tarball, "r:gz") as tf:
        for m in sorted(tf.getmembers(), key=lambda x: x.name):
            n = m.name
            if not m.isfile() or not re.match(r"^wafw00f-master/wafw00f/plugins/[^/]+\.py$", n):
                continue
            if n.endswith("/__init__.py"):
                continue
            src = tf.extractfile(m).read().decode("utf-8", errors="replace")
            try:
                parsed = _parse_wafw00f_plugin(src, n)
            except Exception as e:
                waf_parse_errors.append({"file": n, "error": repr(e)})
                continue
            if not parsed["name"]:
                waf_parse_errors.append({"file": n, "error": "no NAME"})
                continue
            waf_plugins += 1
            waf_sig_total += parsed["signature_count"]
            for k, v in parsed["signatures"].items():
                waf_call_counts[k] += len(v)
            _fp_record(
                fp_records, "wafw00f", parsed["name"],
                categories=["WAF"],
                signature_types=sorted(k for k, v in parsed["signatures"].items() if v),
                signature_count=parsed["signature_count"],
                payload={"plugin_file": parsed["plugin_file"], "signatures": parsed["signatures"]},
            )
    source_stats["wafw00f"] = {
        "license": "BSD-3-Clause",
        "tarball": "raw/deep-wordlists/wafw00f/wafw00f-master.tar.gz",
        "plugins_indexed": waf_plugins,
        "signature_entries": waf_sig_total,
        "signature_type_counts": dict(sorted(waf_call_counts.items())),
        "parse_errors": waf_parse_errors,
    }

    # ---- cdncheck (MIT) ----
    cdn_doc = json.loads((raw / "cdncheck/sources_data.json").read_text(encoding="utf-8"))
    provider_data: dict[str, dict] = {}
    cdn_stats = {"sections": {}, "valid_cidr_entries": 0, "invalid_cidr_entries": 0, "invalid_cidrs": []}
    for role, label in [("cdn", "CDN"), ("waf", "WAF"), ("cloud", "Cloud"), ("common", "CNAME")]:
        section = cdn_doc.get(role, {}) or {}
        cdn_stats["sections"][role] = {
            "providers": len(section),
            "entries": sum(len(v) for v in section.values()),
        }
        for provider, values in section.items():
            vals = [str(x) for x in values]
            p = provider_data.setdefault(provider.casefold(), {"provider": provider, "roles": [], "data": {}})
            p["roles"].append(role)
            p["data"][role] = vals
            if role in ("cdn", "waf", "cloud"):
                valid, invalid = _count_cidr_entries(vals)
                cdn_stats["valid_cidr_entries"] += valid
                cdn_stats["invalid_cidr_entries"] += invalid
                if invalid:
                    cdn_stats["invalid_cidrs"].append({"provider": provider, "role": role, "invalid": invalid})
    for key, p in sorted(provider_data.items()):
        role_cats = [WHATS_CATEGORY_MAP[r] for r in p["roles"]]
        total_entries = sum(len(v) for v in p["data"].values())
        payload = {"provider_key": p["provider"], "roles": p["roles"], "data": p["data"]}
        _fp_record(
            fp_records, "cdncheck", p["provider"],
            categories=role_cats,
            signature_types=sorted(p["roles"]),
            signature_count=total_entries,
            payload=payload,
        )
    source_stats["cdncheck"] = {
        "license": "MIT",
        "providers": len(provider_data),
        "provider_keys": sorted(provider_data.keys()),
        "section_providers": {k: v["providers"] for k, v in cdn_stats["sections"].items()},
        "section_entries": {k: v["entries"] for k, v in cdn_stats["sections"].items()},
        "valid_cidr_entries": cdn_stats["valid_cidr_entries"],
        "invalid_cidr_entries": cdn_stats["invalid_cidr_entries"],
        "invalid_cidrs": cdn_stats["invalid_cidrs"],
    }

    # ---- httpx dependency evidence ----
    go_mod_path = raw / "httpx-deps/go.mod"
    go_mod = go_mod_path.read_text(encoding="utf-8", errors="replace")
    hx = {}
    for line in go_mod.splitlines():
        for mod in ("github.com/projectdiscovery/wappalyzergo", "github.com/projectdiscovery/cdncheck"):
            if mod in line and not line.strip().startswith("//"):
                parts = line.split()
                if len(parts) >= 2:
                    hx[mod.rsplit("/", 1)[-1]] = parts[1]
    source_stats["httpx"] = {
        "license": "MIT",
        "standalone_tech_db": False,
        "dependencies_from_go_mod": hx,
        "note": "httpx consumes wappalyzergo fingerprints and cdncheck CDN/WAF/cloud data; no separate tech database exists in its repo tree.",
    }

    # ---- finalize lists and ordering ----
    for rec in fp_records.values():
        rec["categories"] = _unique_sorted(rec["categories"])
        rec["implies"] = _unique_sorted(rec["implies"])
        rec["requires"] = _unique_sorted(rec["requires"])
        rec["excludes"] = _unique_sorted(rec["excludes"])
        rec["cpe"] = _unique_sorted(rec["cpe"])
        rec["signature_types"] = _unique_sorted(rec["signature_types"])
        rec["name_variants"] = _unique_sorted(set(rec["name_variants"]))
        rec["sources"] = sorted(rec["sources"], key=lambda s: ["webappanalyzer", "wappalyzergo", "whatweb", "wafw00f", "cdncheck"].index(s) if s in ["webappanalyzer", "wappalyzergo", "whatweb", "wafw00f", "cdncheck"] else 99)

    records_list = [fp_records[k] for k in sorted(fp_records)]
    # ---- stats ----
    source_names = ["webappanalyzer", "wappalyzergo", "whatweb", "wafw00f", "cdncheck"]
    src_sets = {s: {r["key"] for r in records_list if s in r["sources"]} for s in source_names}
    overlaps = {}
    for i, a in enumerate(source_names):
        for b in source_names[i + 1:]:
            overlaps[f"{a}|{b}"] = len(src_sets[a] & src_sets[b])
    source_union = len(set().union(*src_sets.values()))
    cat_counter = Counter()
    cat_records = defaultdict(int)
    for r in records_list:
        for c in r["categories"]:
            cat_counter[c] += 1
    with_sig = sum(1 for r in records_list if r["signature_count"] > 0)
    by_source_count = {s: len(src_sets[s]) for s in source_names}
    source_mult = Counter(len(r["sources"]) for r in records_list)
    # wappalyzer categories present only in other sources too; category_counter counts unique unified records
    fp_stats = {
        "generated_at_utc": utc_now(),
        "merge_rules": (
            "unified records keyed by casefolded, whitespace-collapsed technology name; for wafw00f a trailing "
            "parenthetical vendor qualifier is stripped before keying. No fuzzy/alias merging beyond this."
        ),
        "sources": source_stats,
        "unified": {
            "records": len(records_list),
            "source_record_counts": by_source_count,
            "source_union": source_union,
            "source_union_check": source_union == len(records_list),
            "source_pairwise_overlaps": overlaps,
            "records_by_source_multiplicity": {str(k): v for k, v in sorted(source_mult.items())},
            "records_with_signatures": with_sig,
            "records_without_detection_signatures": len(records_list) - with_sig,
            "records_with_categories": sum(1 for r in records_list if r["categories"]),
            "total_signature_entries": sum(r["signature_count"] for r in records_list),
            "category_records": dict(sorted(cat_counter.items())),
            "top_categories": dict(cat_counter.most_common(25)),
            "name_variants_collapsed": sum(1 for r in records_list if len(r["name_variants"]) > 1),
        },
    }

    # ---- write normalized fingerprint outputs ----
    fp_blob = json.dumps(
        {"schema_version": 1, "generated_at_utc": fp_stats["generated_at_utc"],
         "description": "Unified web-technology / WAF / CDN fingerprint index (per-source licences retained beneath sources.*)",
         "stats": fp_stats["unified"], "records": records_list},
        ensure_ascii=False, separators=(",", ":"),
    ).encode("utf-8")
    fp_gz_path = NORM_DIR / "fingerprints.json.gz"
    fp_sha = write_gz_bytes(fp_gz_path, fp_blob)

    # Compact CSV index (one row per unified record)
    csv_buf = io.StringIO(newline="")
    w = csv.writer(csv_buf)
    w.writerow(["key", "name", "sources", "source_count", "categories", "signature_types", "signature_count",
                "implies", "website", "description", "whatweb_files", "wafw00f_files", "cdncheck_roles"])
    for r in records_list:
        wh = r["signatures"].get("whatweb")
        wf = r["signatures"].get("wafw00f")
        cc = r["signatures"].get("cdncheck")
        def _files(x):
            if x is None: return ""
            xs = x if isinstance(x, list) else [x]
            return ";".join(str(i.get("plugin_file", "")) for i in xs if isinstance(i, dict))
        roles = ""
        if isinstance(cc, dict):
            roles = ";".join(cc.get("roles", []))
        w.writerow([
            r["key"], r["name"], ";".join(r["sources"]), len(r["sources"]), ";".join(r["categories"]),
            ";".join(r["signature_types"]), r["signature_count"], ";".join(r["implies"]), r["website"] or "",
            (r["description"] or "").replace("\n", " "), _files(wh), _files(wf), roles,
        ])
    csv_bytes = csv_buf.getvalue().encode("utf-8")
    csv_gz_path = NORM_DIR / "fingerprints.csv.gz"
    csv_sha = write_gz_bytes(csv_gz_path, csv_bytes)
    tech_names = sorted({r["name"] for r in records_list})
    tech_path = NORM_DIR / "tech_names.txt.gz"
    tech_sha = write_gz_text(tech_path, tech_names)

    fp_stats["outputs"] = {
        "fingerprints.json.gz": {"bytes_gz": fp_gz_path.stat().st_size, "sha256": fp_sha, "records": len(records_list), "bytes_uncompressed": len(fp_blob)},
        "fingerprints.csv.gz": {"bytes_gz": csv_gz_path.stat().st_size, "sha256": csv_sha, "data_rows": len(records_list), "bytes_uncompressed": len(csv_bytes)},
        "tech_names.txt.gz": {"bytes_gz": tech_path.stat().st_size, "sha256": tech_sha, "lines": len(tech_names)},
    }
    write_json(NORM_DIR / "fingerprint_stats.json", fp_stats)
    return fp_stats, {"records_list": records_list, "tech_names": tech_names}


# ---------------------------------------------------------------------------
# Verification + manifest
# ---------------------------------------------------------------------------
def verify_all(records: list[dict], wordlist_stats: dict, fp_stats: dict, probes: list[dict]) -> dict:
    checks = Counter()
    messages = []

    def check(cond: bool, kind: str, msg: str):
        if not cond:
            raise AssertionError(f"verification failed [{kind}]: {msg}")
        checks[kind] += 1

    # 1. Raw payload hashes/sizes
    for r in records:
        p = RAW_DIR / r["path"]
        check(p.is_file(), "raw_exists", r["path"])
        check(p.stat().st_size == r["bytes"], "raw_size", r["path"])
        check(sha256_file(p) == r["sha256"], "raw_sha256", r["path"])
    payload_bytes = sum(r["bytes"] for r in records)
    check(payload_bytes == sum((RAW_DIR / r["path"]).stat().st_size for r in records), "raw_payload_sum", "payload bytes match provenance")
    raw_tree_bytes = sum(p.stat().st_size for p in RAW_DIR.rglob("*") if p.is_file())
    check(raw_tree_bytes <= RAW_BUDGET_BYTES, "raw_budget", f"raw tree {raw_tree_bytes} <= {RAW_BUDGET_BYTES}")
    for ds_key in DATASETS:
        ds_files = [r for r in records if r["dataset"] == ds_key]
        check(len(ds_files) > 0, "dataset_nonempty", ds_key)
        prov_p = RAW_DIR / ds_key / "PROVENANCE.json"
        check(prov_p.is_file(), "dataset_sidecar", str(prov_p))
        sc = json.loads(prov_p.read_text(encoding="utf-8"))
        check(sc["file_count"] == len(ds_files), "dataset_sidecar_count", ds_key)
        check(sc["total_bytes"] == sum(x["bytes"] for x in ds_files), "dataset_sidecar_bytes", ds_key)

    # 2. Wordlist outputs
    for cat, st in wordlist_stats["categories"].items():
        p = ROOT / st["output"]
        check(p.is_file(), "wordlist_exists", st["output"])
        check(p.stat().st_size == st["bytes_gz"], "wordlist_gz_bytes", st["output"])
        check(sha256_file(p) == st["sha256"], "wordlist_gz_sha", st["output"])
        lines = read_gz_text(p).splitlines()
        check(len(lines) == st["unique_labels"], "wordlist_line_count", st["output"])
        check(lines == sorted(set(lines)), "wordlist_sorted_unique", st["output"])
        check(len(lines) == len(set(lines)), "wordlist_unique", st["output"])
    union = wordlist_stats["union"]
    up = ROOT / union["output"]
    check(up.is_file(), "union_exists", union["output"])
    ubytes = up.read_bytes()
    check(len(ubytes) == union["bytes_gz"], "union_bytes", union["output"])
    check(sha256_bytes(ubytes) == union["sha256"], "union_sha", union["output"])
    ulines = read_gz_text(up).splitlines()
    check(len(ulines) == union["unique_labels"], "union_line_count", union["output"])
    check(len(set(ulines)) == len(ulines), "union_unique", union["output"])
    check(ulines == sorted(ulines), "union_sorted", union["output"])
    check(sum(s["accepted_label_lines"] for s in wordlist_stats["sources"]) == wordlist_stats["totals"]["accepted_label_lines"], "wordlist_source_sum", "per-source accepted labels")
    # category sums sanity: every category set should be a subset of union
    uset = set(ulines)
    for cat, st in wordlist_stats["categories"].items():
        lines = read_gz_text(ROOT / st["output"]).splitlines()
        check(set(lines) <= uset, "category_subset_union", cat)

    # 3. Fingerprint outputs
    fpj_path = NORM_DIR / "fingerprints.json.gz"
    check(fpj_path.is_file(), "fp_json_exists", str(fpj_path))
    fpj_sha = sha256_file(fpj_path)
    check(fpj_sha == fp_stats["outputs"]["fingerprints.json.gz"]["sha256"], "fp_json_sha", "fingerprints.json.gz")
    fp_doc = json.loads(read_gz_text(fpj_path))
    check(len(fp_doc["records"]) == fp_stats["unified"]["records"], "fp_record_count", "fingerprints.json records")
    check(fp_doc["stats"]["total_signature_entries"] == sum(r["signature_count"] for r in fp_doc["records"]), "fp_sig_sum", "fingerprint signature total")
    check(fp_doc["stats"]["source_union"] == len(fp_doc["records"]), "fp_union_count", "unified record count")
    csvp = NORM_DIR / "fingerprints.csv.gz"
    check(csvp.is_file(), "fp_csv_exists", str(csvp))
    check(sha256_file(csvp) == fp_stats["outputs"]["fingerprints.csv.gz"]["sha256"], "fp_csv_sha", "fingerprints.csv.gz")
    csv_lines = list(csv.reader(io.StringIO(read_gz_text(csvp))))
    check(len(csv_lines) - 1 == len(fp_doc["records"]), "fp_csv_rows", "fingerprints.csv data rows")
    check(csv_lines[0][:4] == ["key", "name", "sources", "source_count"], "fp_csv_header", "fingerprints.csv header")
    tn_path = NORM_DIR / "tech_names.txt.gz"
    check(tn_path.is_file(), "tech_names_exists", str(tn_path))
    check(sha256_file(tn_path) == fp_stats["outputs"]["tech_names.txt.gz"]["sha256"], "tech_names_sha", "tech_names.txt.gz")
    tn = read_gz_text(tn_path).splitlines()
    check(len(tn) == fp_stats["outputs"]["tech_names.txt.gz"]["lines"] == len(set(tn)), "tech_names_count", "tech_names lines")
    check(tn == sorted(set(r["name"] for r in fp_doc["records"])), "tech_names_sorted", "tech_names sorted")
    for src, st in fp_stats["sources"].items():
        if src == "webappanalyzer":
            check(st["technologies"] > 0 and st["signature_entries"] > 0, "fp_source", src)
        elif src == "wappalyzergo":
            check(st["apps"] > 0 and st["signature_entries"] > 0, "fp_source", src)
        elif src == "whatweb":
            check(st["active_plugins_indexed"] > 0 and st["signature_entries"] > 0, "fp_source", src)
        elif src == "wafw00f":
            check(st["plugins_indexed"] > 0 and st["signature_entries"] > 0 and not st["parse_errors"], "fp_source", src)
        elif src == "cdncheck":
            check(st["providers"] > 0 and st["invalid_cidr_entries"] == 0, "fp_source", src)

    # 4. Probes consistency
    probe_ids = {p["probe_id"] for p in probes}
    check(len(probe_ids) == len(probes), "probes_unique", "probe ids unique")
    check(all(p.get("http_status") is not None for p in probes), "probes_have_http_status", "all probes have HTTP status")
    check(all(p.get("decision") for p in probes), "probes_have_decision", "all probes have decision")
    for p in probes:
        for ex in p.get("extra_probes", []):
            check(ex.get("http_status") is not None, "probe_extra_http_status", f"{p['probe_id']} extra")

    # 5. Cross-file summary consistency
    check(wordlist_stats["totals"]["sources"] == len(wordlist_stats["sources"]), "wordlist_source_count", "totals.sources")
    check(fp_stats["unified"]["records"] == len(fp_doc["records"]), "fp_stats_records", "fingerprint stats vs JSON")

    return {
        "status": "PASS",
        "assertions": sum(checks.values()),
        "by_kind": dict(sorted(checks.items())),
        "raw_payload_bytes": payload_bytes,
        "raw_tree_bytes": raw_tree_bytes,
        "raw_budget_bytes": RAW_BUDGET_BYTES,
        "normalized_files_verified": None,  # filled by manifest builder
    }


def build_manifest(records: list[dict], wordlist_stats: dict, fp_stats: dict, probes: list[dict], verification: dict) -> dict:
    manifest_path = NORM_DIR / "manifest.json"
    # write summary first so manifest can hash it
    # (caller writes summary; manifest just lists files on disk except itself)
    files = []
    for p in sorted(NORM_DIR.rglob("*")):
        if not p.is_file() or p == manifest_path or p.name.endswith(".tmp"):
            continue
        rel = p.relative_to(ROOT).as_posix()
        rec = {
            "path": rel,
            "bytes": p.stat().st_size,
            "sha256": sha256_file(p),
        }
        if rel == "normalized/deep-wordlists/wordlist_stats.json":
            rec["format"] = "json"
            rec["description"] = "wordlist normalization stats (per-source + per-category + union counts)"
        elif rel == "normalized/deep-wordlists/fingerprint_stats.json":
            rec["format"] = "json"
            rec["description"] = "fingerprint source/unified statistics"
        elif rel == "normalized/deep-wordlists/summary.json":
            rec["format"] = "json"
            rec["description"] = "task-7 summary (raw budget, counts, licenses, verification)"
        elif rel.endswith("fingerprints.json.gz"):
            rec["format"] = "json.gz"
            rec["description"] = "unified fingerprint index (records with per-source categories + signatures)"
            rec["records"] = fp_stats["unified"]["records"]
        elif rel.endswith("fingerprints.csv.gz"):
            rec["format"] = "csv.gz"
            rec["description"] = "compact one-row-per-record fingerprint index"
            rec["data_rows"] = fp_stats["unified"]["records"]
        elif rel.endswith("tech_names.txt.gz"):
            rec["format"] = "txt.gz"
            rec["description"] = "sorted unique canonical technology names"
            rec["lines"] = fp_stats["outputs"]["tech_names.txt.gz"]["lines"]
        elif rel.endswith("all_labels.txt.gz"):
            rec["format"] = "txt.gz"
            rec["description"] = "union of normalized wordlist labels across all categories"
            rec["lines"] = wordlist_stats["union"]["unique_labels"]
        elif "/wordlists/" in rel and rel.endswith(".txt.gz"):
            cat = p.name[:-len(".txt.gz")]
            rec["format"] = "txt.gz"
            rec["description"] = f"deduped normalized labels for category '{cat}'"
            rec["lines"] = wordlist_stats["categories"][cat]["unique_labels"]
        files.append(rec)
    by_source = {}
    for s, st in fp_stats["sources"].items():
        by_source[s] = {"license": st.get("license"), **({"record_count": fp_stats["unified"]["source_record_counts"].get(s)} if s in fp_stats["unified"]["source_record_counts"] else {})}
    manifest = {
        "schema_version": 1,
        "generated_at_utc": utc_now(),
        "name": "recon-dataset / deep-wordlists",
        "task": "task-7",
        "note": "Normalized outputs derived from raw/deep-wordlists; raw files are byte-identical upstream payloads (see raw/deep-wordlists/provenance.jsonl). gzip files are deterministic (mtime=0).",
        "normalized_root": "normalized/deep-wordlists",
        "raw": {
            "provenance_jsonl": "raw/deep-wordlists/provenance.jsonl",
            "provenance_summary": "raw/deep-wordlists/PROVENANCE.json",
            "probes_jsonl": "raw/deep-wordlists/probes.jsonl",
            "payload_files": len(records),
            "payload_bytes": sum(r["bytes"] for r in records),
            "tree_bytes": verification["raw_tree_bytes"],
            "budget_bytes": RAW_BUDGET_BYTES,
        },
        "datasets": {
            key: {"title": DATASETS[key]["title"], "license": DATASETS[key]["license"],
                  "license_url": DATASETS[key]["license_url"], "license_evidence": DATASETS[key]["license_evidence"],
                  "raw_files": sum(1 for r in records if r["dataset"] == key),
                  "raw_bytes": sum(r["bytes"] for r in records if r["dataset"] == key)}
            for key in DATASETS
        },
        "wordlists": {
            "sources": wordlist_stats["totals"]["sources"],
            "raw_lines": wordlist_stats["totals"]["raw_lines"],
            "accepted_label_lines": wordlist_stats["totals"]["accepted_label_lines"],
            "unique_labels": wordlist_stats["union"]["unique_labels"],
            "unique_labels_casefold": wordlist_stats["union"]["unique_labels_casefold"],
            "categories": {k: {k2: v2 for k2, v2 in v.items() if k2 != "sample"} for k, v in wordlist_stats["categories"].items()},
            "wordlist_stats_file": "normalized/deep-wordlists/wordlist_stats.json",
        },
        "fingerprints": {
            "unified_records": fp_stats["unified"]["records"],
            "source_record_counts": fp_stats["unified"]["source_record_counts"],
            "total_signature_entries": fp_stats["unified"]["total_signature_entries"],
            "fingerprint_stats_file": "normalized/deep-wordlists/fingerprint_stats.json",
        },
        "probes": {
            "records": len(probes),
            "by_decision": dict(Counter(p["decision"] for p in probes)),
            "by_status": dict(Counter(str(p["http_status"]) for p in probes)),
        },
        "normalized_files": files,
        "verification": verification,
    }
    write_json(manifest_path, manifest)
    return manifest


def verify_manifest() -> None:
    m = json.loads((NORM_DIR / "manifest.json").read_text(encoding="utf-8"))
    for rec in m["normalized_files"]:
        p = ROOT / rec["path"]
        if not p.is_file():
            raise AssertionError(f"manifest file missing: {rec['path']}")
        if p.stat().st_size != rec["bytes"]:
            raise AssertionError(f"manifest bytes mismatch: {rec['path']}")
        if sha256_file(p) != rec["sha256"]:
            raise AssertionError(f"manifest sha256 mismatch: {rec['path']}")
    # summary produced by caller is checked via manifest (it is included in files)
    assert m["raw"]["payload_bytes"] == sum(r["bytes"] for r in json_lines(PROV_JSONL))
    print(f"  manifest verification PASS: {len(m['normalized_files'])} normalized files")


def json_lines(path: Path):
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            yield json.loads(line)


# ---------------------------------------------------------------------------
# Report generation
# ---------------------------------------------------------------------------
def _md_escape(s) -> str:
    return str(s).replace("|", "\\|").replace("\n", " ").strip()


def _fmt_int(n) -> str:
    return f"{int(n):,}"


def _fmt_bytes(n) -> str:
    n = int(n)
    if n >= 1024 * 1024:
        return f"{n:,} B ({n / (1024 * 1024):.2f} MiB)"
    if n >= 1024:
        return f"{n:,} B ({n / 1024:.1f} KiB)"
    return f"{n:,} B"


def build_report(records: list[dict], raw_agg: dict, wordlist_stats: dict, fp_stats: dict,
                 probes: list[dict], summary: dict, manifest: dict, report_now: str) -> str:
    by_path = {r["path"]: r for r in records}
    payload_bytes = raw_agg["payload_bytes"]
    tree_bytes = summary["raw"]["tree_bytes"]
    L = []
    A = L.append
    A("# Deep wordlists, endpoint dictionaries & technology fingerprints (task-7)")
    A("")
    A(f"**Teammate:** `words2` · **Status:** complete · **Build time (UTC):** {report_now}")
    A("")
    A("**Write scope used:** `raw/deep-wordlists/`, `normalized/deep-wordlists/`, `scripts/collect_deep_wordlists.py`, `reports/deep-wordlists.md`. Root docs, root manifest, `SHA256SUMS`, `manifests/`, and all other dataset directories were not modified.")
    A("")
    A("**Raw budget:** " + _fmt_bytes(payload_bytes) + " of downloaded payload; whole raw tree (including provenance sidecars and probes) "
      + _fmt_bytes(tree_bytes) + " ≤ **" + _fmt_bytes(RAW_BUDGET_BYTES) + "** — PASS.")
    A("")
    A("## 1. Result at a glance")
    A("")
    wl_t = wordlist_stats["totals"]
    A(f"- **{len(records)} raw files / {len(DATASETS)} dataset families** downloaded byte-identical from upstream; **{_fmt_bytes(payload_bytes)}** payload ({_fmt_bytes(tree_bytes)} raw tree). All raw SHA-256 values were re-read and verified.")
    A(f"- **{wl_t['sources']} wordlist sources** normalized into **{len(wordlist_stats['categories'])} categories**; "
      f"{_fmt_int(wl_t['raw_lines'])} raw lines → {_fmt_int(wl_t['accepted_label_lines'])} accepted labels → "
      f"**{_fmt_int(wordlist_stats['union']['unique_labels'])} unique labels** (case-sensitive; "
      f"{_fmt_int(wordlist_stats['union']['unique_labels_casefold'])} unique casefolded).")
    A(f"- **{fp_stats['unified']['records']:,} unified technology fingerprint records** from five databases "
      f"({fp_stats['unified']['records_with_signatures']:,} with detection signatures; "
      f"{fp_stats['unified']['total_signature_entries']:,} signature entries).")
    A(f"- **{len(probes)} live candidate probes** recorded (rejected / alternative / scope-excluded), including licence evidence probes; "
      f"all selected sources were anonymously downloadable — **no accounts, API keys or paywalls were used**.")
    A("- Primary wordlist additions: Assetnote automated 2026-02-27 HTTP-Archive directories / API routes / parameters / file-extension lists, Assetnote .bak backups and two GitHub-derived wordlists; SecLists raft/DirBuster/API/GraphQL/parameter/backup/tech-specific lists; dirsearch db; FuzzDB discovery subsets; Escape GraphQL 10k+100k tiers.")
    A("- Primary fingerprint additions: enthec/webappanalyzer (GPL-3.0), ProjectDiscovery wappalyzergo (MIT), WhatWeb active plugins (GPL-2.0), wafw00f plugins (BSD-3-Clause), cdncheck CDN/WAF/cloud ranges + CNAMEs (MIT); httpx dependency provenance recorded (no standalone DB).")
    A("")
    A("## 2. Live verification & method")
    A("")
    A("- Every raw URL was fetched over HTTPS with Python `urllib` (stdlib only). Raw files are the exact response bodies; SHA-256, byte count, HTTP status, content-type, ETag/Last-Modified (when sent), final URL and UTC fetch timestamps are in `raw/deep-wordlists/provenance.jsonl` and per-dataset `PROVENANCE.json`.")
    A("- Candidate/rejected sources were probed live with `HEAD`/`GET`; records are in `raw/deep-wordlists/probes.jsonl`. `--probe` re-runs them; default runs reuse the saved probe JSON.")
    A("- Normalization is deterministic and offline: `python3 scripts/collect_deep_wordlists.py` re-verifies raw hashes and regenerates all normalized outputs, summary, manifest and this report. `--refresh` re-downloads raw files; `--probe` re-probes candidates.")
    A("- Initial discovery used the GitHub REST API (unauthenticated; no token) and raw/codeload URLs. `web_search` returned HTTP 402 *Insufficient Balance* on this host, so discovery relied on GitHub API tree/metadata calls and direct repository/raw probes. GitHub's unauthenticated search limit was hit intermittently (HTTP 403); no fact depends on the failed search tool.")
    A("- Licence audit: every dataset has a stored licence file or README/copyright notice; exact evidence is quoted in §3, §6 and in each `raw/deep-wordlists/<dataset>/PROVENANCE.json`.")
    A("")
    A("## 3. Raw sources downloaded (all HTTP 200 at fetch time)")
    A("")
    A("| Dataset (raw dir) | Files | Raw payload | Licence | Why selected |")
    A("|---|---:|---:|---|---|")
    for ds in DATASETS:
        files = [r for r in records if r["dataset"] == ds]
        ds_bytes = sum(r["bytes"] for r in files)
        A(f"| `{ds}` | {len(files)} | {ds_bytes:,} B | **{_md_escape(DATASETS[ds]['license'])}** | {_md_escape(DATASETS[ds]['why'])} |")
    A(f"| **Total** | **{len(records)}** | **{payload_bytes:,} B** | | |")
    A("")
    A("**Licence evidence (compact):**")
    A("")
    for ds in DATASETS:
        A(f"- **{ds}** — {DATASETS[ds]['license']}. {DATASETS[ds]['license_evidence']} Evidence URL: <{DATASETS[ds]['license_url']}>")
    A("")
    A("Key raw SHA-256 values (all files are re-hashed by the script; complete list in `raw/deep-wordlists/provenance.jsonl`):")
    A("")
    A("| Raw artifact | Bytes | SHA-256 |")
    A("|---|---:|---|")
    key_paths = [
        "assetnote-wordlists/data/automated/httparchive_directories_1m_2026_02_27.txt",
        "assetnote-wordlists/data/automated/httparchive_apiroutes_2026_02_27.txt",
        "assetnote-wordlists/data/automated/httparchive_parameters_top_1m_2026_02_27.txt",
        "assetnote-wordlists/data/automated/httparchive_html_htm_2026_02_27.txt",
        "assetnote-wordlists/data/manual/wordlist_no_underscores.txt",
        "assetnote-wordlists/data/manual/wordlist_with_underscores.txt",
        "seclists-web-content/Discovery/Web-Content/DirBuster-2007_directory-list-2.3-big.txt",
        "seclists-web-content/Discovery/Web-Content/api/api-endpoints.txt",
        "seclists-web-content/Discovery/Web-Content/burp-parameter-names.txt",
        "dirsearch/db/dicc.txt",
        "fuzzdb-discovery/discovery/predictable-filepaths/KitchensinkDirectories.txt",
        "graphql-wordlist/wordlists/100k/overallWordlist-100k.txt",
        "webappanalyzer/src/technologies/a.json",
        "wappalyzergo/fingerprints_data.json",
        "whatweb/whatweb-master.tar.gz",
        "wafw00f/wafw00f-master.tar.gz",
        "cdncheck/sources_data.json",
        "httpx-deps/go.mod",
    ]
    for kp in key_paths:
        if kp in by_path:
            r = by_path[kp]
            A(f"| `{kp}` | {r['bytes']:,} | `{r['sha256']}` |")
    A("")
    A("## 4. Normalized wordlists — exact counts")
    A("")
    A("Rules: decode UTF-8 with replacement and splitlines; strip surrounding whitespace; skip blank lines, lines beginning with `#` and slash-only entries; strip leading/trailing `/`; drop labels containing control characters or longer than 4096 chars; allow internal spaces (e.g. DirBuster entries such as `video games`); dedupe case-sensitively; preserve case, query strings, percent-encoding and internal slashes. Gzip output is deterministic (`mtime=0`).")
    A("")
    A("| Category | Sources | Accepted label lines | **Unique labels** | Unique (casefolded) | gzip bytes | Sample (sorted first 5) |")
    A("|---|---:|---:|---:|---:|---:|---|")
    for cat, st in wordlist_stats["categories"].items():
        sample = ", ".join("`" + x.replace("`", "`") + "`" for x in st["sample"])
        A(f"| `{cat}` | {st['sources']} | {st['accepted_label_lines']:,} | **{st['unique_labels']:,}** | {st['unique_labels_casefold']:,} | {st['bytes_gz']:,} | {_md_escape(sample)} |")
    A(f"| **Union `all_labels`** | — | — | **{wordlist_stats['union']['unique_labels']:,}** | {wordlist_stats['union']['unique_labels_casefold']:,} | {wordlist_stats['union']['bytes_gz']:,} | deduped across every category/source |")
    A("")
    A(f"Totals: raw lines **{wl_t['raw_lines']:,}**; accepted label lines **{wl_t['accepted_label_lines']:,}**; "
      f"skipped blank **{wl_t['blank_lines']:,}**, comments **{wl_t['comment_lines']:,}**, slash-only **{wl_t['slash_only_lines']:,}**, "
      f"control-character **{wl_t['control_character_lines']:,}**, too-long **{wl_t['too_long_lines']:,}**. "
      f"Duplicates removed across sources: **{wl_t['accepted_label_lines'] - wordlist_stats['union']['unique_labels']:,}** label lines "
      f"(plus case-only duplicates counted separately by casefold).")
    A("")
    A("Category totals overlap where lists overlap (e.g. a path can appear in directories and high_signal sources); the union column is deduped across all sources. Pairwise overlaps are recorded in `wordlist_stats.json` → `category_pairwise_overlap`.")
    A("")
    A("### 4.1 Assetnote selected lists (Apache-2.0; automated snapshot 2026-02-27)")
    A("")
    A("| Raw file (under `raw/deep-wordlists/assetnote-wordlists/`) | Category | Raw lines | Accepted labels | Unique | Index line count | Delta |")
    A("|---|---|---:|---:|---:|---:|---:|")
    for st in wordlist_stats["sources"]:
        if st["dataset"] == "assetnote-wordlists":
            A(f"| `{st['rel_path']}` | {','.join(st['categories'])} | {st['raw_lines']:,} | {st['accepted_label_lines']:,} | {st['unique_labels']:,} | {st.get('assetnote_metadata_line_count', '—')} | {st.get('assetnote_metadata_line_count_delta', '—')} |")
    A("")
    A("`Delta = raw splitlines − index Line Count`. Small deltas are trailing-newline/blank-line accounting differences; raw files are unmodified.")
    A("")
    A("**Assetnote files rejected as oversized / duplicate coverage** (probed live; see §8): `best-dns-wordlist.txt` (140,842,282 B), `httparchive_js_2026_02_27.txt` (64,725,653 B), `dot_filenames.txt` (74,750,104 B), `html.txt` (112,913,040 B actual; index says 107.7mb), `php.txt` (85,270,800 B; index 81.3mb), `xml_filenames.txt` (53,246,555 B; index 50.8mb), `phpmillion.txt` (57,803,859 B; index 55.1mb). Older manual `raft-*` lists were not duplicated because the same MIT-licensed raft source is collected directly from SecLists.")
    A("")
    A("Assetnote index coverage note: the 2026 `automated.json` (12 entries) and `manual.json` (41 entries) contain directory, route, parameter, file-extension and DNS dictionaries, but no dedicated cloud-provider or technology-name wordlists. That layer is covered here by cdncheck (cloud/CDN/WAF provider ranges), wafw00f/WhatWeb/Wappalyzer tech names, and SecLists cloud/tech-specific paths (Kubernetes, Docker-API, Elasticsearch-Kibana, hashicorp, Service-Specific, Web-Servers).")
    A("")
    A("### 4.2 SecLists Discovery/Web-Content selection (MIT)")
    A("")
    A(f"Selected **{sum(1 for s in wordlist_stats['sources'] if s['dataset']=='seclists-web-content')}** files. Library/GitHub paths are relative to `raw/deep-wordlists/seclists-web-content/Discovery/Web-Content/`. Groups:")
    A("")
    A("- Directories/content discovery: `common.txt`, `common_directories.txt`, `combined_directories.txt`, DirBuster 2.3 small/medium/big, raft small/medium/large directories, `quickhits.txt` (high-signal category).")
    A("- Word stems and files/extensions: raft small/medium/large words, files and extensions; `web-all-content-types.txt`, `web-extensions-big.txt`, `web-extensions.txt`; `dsstorewordlist.txt`, `UnixDotfiles.fuzz.txt`, `versioning_metafiles.txt`, `rssfeed-files.txt`, `reverse-proxy-inconsistencies.txt`.")
    A("- API routes/objects/actions: `api/actions*.txt`, `api/objects*.txt`, `api/api-endpoints.txt`, `api/api-endpoints-res.txt`, `api/api-seen-in-wild.txt`, `api/ispsystem_billmanager_api.txt`, `api/salesforce-aura-objects.txt`, `common-api-endpoints-mazen160.txt`.")
    A("- GraphQL: `graphql.txt`. Parameters: `burp-parameter-names.txt`. Backups: `Common-DB-Backups.txt`.")
    A("- Cloud/infra: `hashicorp-consul-api.txt`, `hashicorp-vault.txt`, `Service-Specific/{Docker-API,Kubernetes,Elasticsearch-Kibana}.txt`.")
    A("- Technology-specific: `Service-Specific/*` (GitLab, Grafana, Jenkins-Hudson, Keycloak, Swagger, WebLogic, WebSphere, Prometheus, PulseSecure, Forefront, openwrt, rstp, confluence, SAP), `Web-Servers/*`, `SAP-NetWeaver.txt`, `Roundcube-123.txt`, `ActiveDirectory-small.txt`, `coldfusion.txt`, `domino-*`, `netware.txt`, `ntlm-directories.txt`, `mcp-server.txt`, `oauth-oidc-scopes.txt`, `sap-analytics-cloud.txt`, `wso2-enterprise-integrator.txt`.")
    A("- Excluded by policy (live-probed, not downloaded): `Passwords.fuzz.txt` (527 B) and `Logins.fuzz.txt` (1,078 B). Oversized CMS dump `CMS/trickest-cms-wordlist/magento-all-levels.txt` (18,117,734 B) and lowercase DirBuster duplicates were rejected.")
    A("")
    A("### 4.3 Other dictionaries")
    A("")
    A("- **dirsearch (GPL-2.0; README-only licence evidence):** 43 files — `db/dicc.txt` (143,534 B) + 35 category files + 7 templates; categories cover common/web/aggressive directories, backups, conf/db/extensions/logs, vcs/keys filenames, dotnet/java/node/php/python tech paths, infra aws/docker/k8s, and template placeholders. `keys.txt` is filename-only (`.key`, `.pem`, `.ssh/id_rsa`, …), not credential material.")
    A("- **FuzzDB discovery subset (mixed permissive licences; `_copyright.txt`):** 17 discovery lists (KitchensinkDirectories, Skipfish wordlist, extension sets, 3-char extension brute, dotfiles, RFC5785, proxy-conf, TFTP, HTTP methods, URI schemes, WebSocket subprotocols, WordPress + top-225 plugins). No attack payloads, backdoors, webshells or username/password lists were downloaded.")
    A("- **GraphQL wordlist (AGPL-3.0):** 10k and 100k tiers, 12 TXT files each (argument/field/mutation/operation/query/subscription/type/overall). Root combined TXT (19.2 MB) and CSV (42.2 MB) were rejected as oversized/superseded.")
    A("- **OpenAPI/Swagger coverage:** `Service-Specific/Swagger.txt` (94,380 B) plus API actions/objects/endpoint dictionaries; the standalone `z5jt/API-documentation-Wordlist` and `ayoubfathi/leaky-paths` repositories were rejected for having no licence (live HEAD/API probes in §8).")
    A("")
    A("## 5. Normative counts per wordlist source")
    A("")
    A("| Source (dataset/path) | Category | Raw lines | Accepted | Unique | Dups |")
    A("|---|---|---:|---:|---:|---:|")
    for st in wordlist_stats["sources"]:
        A(f"| `{st['path']}` | {','.join(st['categories'])} | {st['raw_lines']:,} | {st['accepted_label_lines']:,} | {st['unique_labels']:,} | {st['duplicate_label_lines']:,} |")
    A("")
    A("## 6. Technology fingerprint databases — normalized index")
    A("")
    A("### 6.1 Source coverage")
    A("")
    A("| Source | Raw records | Indexed coverage | Categories / structure | Signature entries | Licence |")
    A("|---|---:|---|---|---:|---|")
    wa = fp_stats["sources"]["webappanalyzer"]; wz = fp_stats["sources"]["wappalyzergo"]; ww = fp_stats["sources"]["whatweb"]; wf = fp_stats["sources"]["wafw00f"]; cc = fp_stats["sources"]["cdncheck"]; hx = fp_stats["sources"]["httpx"]
    A(f"| enthec/webappanalyzer | {wa['technologies']:,} technologies (27 letter files) | all tech names, categories, signature maps | {wa['categories_defined']} categories, {wa['groups_defined']} groups; signature types: {', '.join(f'{k} ({v:,})' for k,v in list(wa['signature_type_counts'].items())[:8])} … | {wa['signature_entries']:,} | GPL-3.0 |")
    A(f"| wappalyzergo | {wz['apps']:,} apps | all apps | {wz['categories_defined']} categories; signature types: {', '.join(f'{k} ({v:,})' for k,v in list(wz['signature_type_counts'].items())[:8])} … | {wz['signature_entries']:,} | MIT |")
    A(f"| WhatWeb | {ww['active_plugins_indexed']:,} active plugins (of {ww['tar_files_total']:,} tar files; {ww['plugins_disabled_not_indexed']} plugins-disabled skipped) | plugin name/version/description/website + signature key counts | 30 indicator key types; matches block in {ww['active_plugins_indexed'] - ww['missing_fields'].get('matches_block',0):,} plugins | {ww['signature_entries']:,} | GPL-2.0 |")
    A(f"| wafw00f | {wf['plugins_indexed']:,} plugins | NAME + WAF match calls | header {wf['signature_type_counts'].get('headers',0):,}, cookie {wf['signature_type_counts'].get('cookies',0):,}, content {wf['signature_type_counts'].get('content',0):,}, status {wf['signature_type_counts'].get('status',0)}, reason {wf['signature_type_counts'].get('reason',0)} | {wf['signature_entries']:,} | BSD-3-Clause |")
    A(f"| cdncheck | {cc['providers']:,} providers | provider keys in cdn/waf/cloud/common | {cc['section_providers']} | {cc['section_entries']} | MIT |")
    A(f"| httpx | dependency provenance only | go.mod pins wappalyzergo {hx.get('dependencies_from_go_mod',{}).get('wappalyzergo','?')} and cdncheck {hx.get('dependencies_from_go_mod',{}).get('cdncheck','?')} | no standalone tech DB | — | MIT |")
    A("")
    A("### 6.2 Unified index statistics")
    A("")
    u = fp_stats["unified"]
    A(f"- **Unified records:** {u['records']:,}; source union check: {u['source_union']:,} (`{u['source_union_check']}`).")
    A(f"- Records by source multiplicity: {u['records_by_source_multiplicity']}.")
    A(f"- Records with ≥1 detection signature: **{u['records_with_signatures']:,}**; without: {u['records_without_detection_signatures']:,}; with categories: {u['records_with_categories']:,}; collapsed name variants: {u['name_variants_collapsed']:,}.")
    A(f"- Total signature entries: **{u['total_signature_entries']:,}**. Definition: webappanalyzer/wappalyzergo detection-map/list entries; WhatWeb `:key=>` indicator literals (excluding `name`/`certainty`/`string`); wafw00f extracted call literals; cdncheck CIDR/CNAME entries. Per-source counts are not semantically identical.")
    A("- Source pair overlaps:")
    A("")
    A("| Pair | Shared normalized keys |")
    A("|---|---:|")
    for k, v in u["source_pairwise_overlaps"].items():
        A(f"| {k.replace('|', ' × ')} | {v:,} |")
    A("")
    A("- Top categories (number of unified records; categories are unioned across sources): " + ", ".join(f"{k} ({v:,})" for k, v in list(u["top_categories"].items())[:15]) + ".")
    A("- `cdncheck` CIDR sanity: " + f"{cc['valid_cidr_entries']:,} valid CIDR entries, {cc['invalid_cidr_entries']} invalid.")
    A("- `whatweb` missing fields (absent in upstream plugin): " + json.dumps(ww["missing_fields"], sort_keys=True) + ".")
    A("- `wafw00f` parse errors: " + (json.dumps(wf["parse_errors"]) if wf["parse_errors"] else "none") + ".")
    A("- Category-id caveat: wappalyzergo references category id `112` for " + str(wz.get("unknown_category_ids", {}).get("112", 0)) + " apps but its `categories_data.json` has no id 112; those names are left unresolved (raw category ids remain in the per-source payload). webappanalyzer has no unresolved category ids.")
    A("")
    A("### 6.3 Output schema")
    A("")
    A("- `normalized/deep-wordlists/fingerprints.json.gz`: `{schema_version, generated_at_utc, description, stats, records:[...]}`. Each record: `key`, `name`, `name_variants`, `sources`, `categories`, `description`, `website`, `implies`, `requires`, `excludes`, `cpe`, `flags`, `signature_types`, `signature_count`, `signatures` (per source: `webappanalyzer`/`wappalyzergo` raw detection maps + category ids; `whatweb` plugin file, version, indicator counts, passive/aggressive flags; `wafw00f` extracted header/cookie/content/status/reason literals; `cdncheck` role → CIDR/CNAME lists).")
    A("- `normalized/deep-wordlists/fingerprints.csv.gz`: one row per unified record: `key,name,sources,source_count,categories,signature_types,signature_count,implies,website,description,whatweb_files,wafw00f_files,cdncheck_roles`.")
    A("- `normalized/deep-wordlists/tech_names.txt.gz`: sorted unique canonical technology names.")
    A("- Merge key: casefolded + whitespace-collapsed name; for wafw00f only, a trailing parenthetical vendor qualifier is stripped before keying (e.g. `Cloudflare (Cloudflare Inc.)` → `cloudflare`). No fuzzy aliasing beyond this; names differing by wording (e.g. `Apache` vs `Apache HTTP Server`) remain separate records.")
    A("- Licences are retained per source and per raw dataset. The unified index is a mixed-licence derivative: GPL-3.0 (webappanalyzer), GPL-2.0 (WhatWeb), AGPL-3.0 (graphql wordlists), MIT (wappalyzergo, cdncheck, httpx), BSD-3-Clause (wafw00f). Do not redistribute the combined index without honouring each source's terms; copyleft sources are clearly identified in `manifest.json` and `fingerprint_stats.json`.")
    A("")
    A("## 7. Normalized outputs (hashes re-verified)")
    A("")
    A("| File (under `normalized/deep-wordlists/`) | Bytes | Records / lines | SHA-256 |")
    A("|---|---:|---:|---|")
    for rec in manifest["normalized_files"]:
        rel = rec["path"].replace("normalized/deep-wordlists/", "")
        cnt = rec.get("lines", rec.get("records", rec.get("data_rows", "")))
        A(f"| `{rel}` | {rec['bytes']:,} | {cnt if cnt != '' else '—'} | `{rec['sha256']}` |")
    man_bytes = (NORM_DIR / "manifest.json").stat().st_size
    man_sha = sha256_file(NORM_DIR / "manifest.json")
    A(f"| `manifest.json` | {man_bytes:,} | — | `{man_sha}` |")
    A("")
    A("`manifest.json` lists every normalized file except itself; it includes raw counts, licences, probe counts and verification results. `summary.json` is the machine-readable roll-up.")
    A("")
    A("## 8. Rejected / alternative / scope-excluded candidates (live probes)")
    A("")
    A(f"{len(probes)} probe records were recorded in `raw/deep-wordlists/probes.jsonl`; decisions: " + ", ".join(f"{k}={v}" for k, v in sorted(Counter(p['decision'] for p in probes).items())) + ". HTTP status counts: " + ", ".join(f"{k}={v}" for k, v in sorted(Counter(str(p['http_status']) for p in probes).items())) + ".")
    A("")
    A("| Probe id | Candidate | HTTP | Size (B) | Licence status | Decision / reason |")
    A("|---|---|---:|---:|---|---|")
    for p in probes:
        size = p.get("content_length_header")
        size_s = f"{size:,}" if isinstance(size, int) else (str(size) if size is not None else "—")
        A(f"| `{p['probe_id']}` | {_md_escape(p['candidate'])} | {p['http_status']} | {size_s} | {_md_escape(p.get('license_status',''))} — {_md_escape(p.get('license',''))} | **{p['decision']}** ({p['reason_code']}): {_md_escape(p['reason'])} |")
    A("")
    A("Additional licence probes embedded in the JSONL (HTTP status shown; API `license` field is readable there):")
    A("")
    for p in probes:
        for ex in p.get("extra_probes", []):
            extra = f"license_spdx={ex.get('license_spdx')!r}" if "license_spdx" in ex else ""
            if "license_keyword_mentions" in ex:
                extra = f"README license-keyword mentions={ex['license_keyword_mentions']}"
            A(f"- `{p['probe_id']}` → {ex.get('label','')}: HTTP {ex.get('http_status')} ({extra or 'no body metadata'}) — <{ex['url']}>")
    A("")
    A("**Scope exclusions (not probes, policy):** SecLists `Passwords.fuzz.txt`, `Logins.fuzz.txt`, and CMS/credential dumps; FuzzDB `attack/`, `web-backdoors/`, `wordlists-user-passwd/`, backdoor/shell lists; Assetnote DNS lists already covered in phase-1; `OneListForAll` (no licence); `BoWordlist` (404/removed); API-doc wordlist and leaky-paths (no licence). No password/JWT-secret/credential dumps, exploit payload libraries, backdoors or botnet data were downloaded.")
    A("")
    A("## 9. Verification summary")
    A("")
    ver = summary["verification"]
    A(f"- **Result: {ver['status']}** — {ver['assertions']:,} assertions.")
    A("- Assertions include: for every raw record — file exists, exact byte count and SHA-256 match; every dataset sidecar count/bytes; raw tree ≤ 250 MiB; every category gzip — bytes, SHA-256, decompressed line count, sorted/unique; category ⊆ union; per-source accepted-line sum equals totals; fingerprint JSON records/signature sums/source union; CSV data-row count; tech-name line count; probe JSON has HTTP status and decision; manifest lists every normalized file with matching bytes/SHA-256.")
    A(f"- Raw payload verified: **{payload_bytes:,} B** over **{len(records)}** files; raw tree: **{tree_bytes:,} B / {RAW_BUDGET_BYTES:,} B** budget ({tree_bytes / RAW_BUDGET_BYTES * 100:.1f}% used).")
    A(f"- Wordlists verified: {len(wordlist_stats['categories'])} category files + `all_labels.txt.gz`; union {wordlist_stats['union']['unique_labels']:,} lines; fingerprint outputs: fingerprints.json.gz ({fp_stats['unified']['records']:,} records), fingerprints.csv.gz ({fp_stats['unified']['records']:,} data rows), tech_names.txt.gz ({fp_stats['outputs']['tech_names.txt.gz']['lines']:,} lines).")
    A("- Reproduce offline: `python3 scripts/collect_deep_wordlists.py` (checks raw hashes; rewrites normalized outputs, manifest and report). Re-download: add `--refresh`. Refresh candidate probes: add `--probe`.")
    A("")
    A("Independent quick re-check:")
    A("")
    A("```sh")
    A("python3 - <<'PY'")
    A("import gzip, hashlib, json")
    A("from pathlib import Path")
    A("R = Path('raw/deep-wordlists')")
    A("prov = [json.loads(l) for l in open(R / 'provenance.jsonl')]")
    A("assert all(hashlib.sha256((R / p['path']).read_bytes()).hexdigest() == p['sha256'] for p in prov)")
    A("m = json.load(open('normalized/deep-wordlists/manifest.json'))")
    A("for f in m['normalized_files']:")
    A("    b = Path(f['path']).read_bytes()")
    A("    assert len(b) == f['bytes'] and hashlib.sha256(b).hexdigest() == f['sha256']")
    A("s = json.load(open('normalized/deep-wordlists/summary.json'))")
    A("print('raw files', len(prov), 'payload bytes', sum(p['bytes'] for p in prov))")
    A("print('wordlist union', s['wordlists']['union_unique_labels'], 'labels; fingerprints', s['fingerprints']['unified_records'])")
    A("PY")
    A("```")
    A("")
    A("## 10. Caveats and limitations")
    A("")
    A("1. **Mixed licences in a unified index.** webappanalyzer is GPL-3.0, WhatWeb GPL-2.0, graphql-wordlist AGPL-3.0, wappalyzergo/cdncheck/httpx MIT, wafw00f BSD-3-Clause, FuzzDB mixed permissive. Raw files are kept under their own licences; per-record `sources` and per-dataset evidence are retained. Do not assume the combined normalized fingerprint index is MIT-only.")
    A("2. **dirsearch licence evidence is README-only** (no LICENSE file; GitHub API license=null). README states GPLv2; if a standalone licence file is required, drop `raw/deep-wordlists/dirsearch` and its normalized contributions. `OneListForAll` was rejected for exactly this reason (no licence statement).")
    A("3. **Assetnote / HTTP Archive:** repo is Apache-2.0; automated lists are derived from HTTP Archive crawl data (HTTP Archive's own dataset licence not separately verified). Wordlists are snapshots (2026-02-27); raw filenames encode the date.")
    A("4. **WhatWeb index is not a reimplementation of WhatWeb.** It normalizes plugin names/metadata and indicator-key *counts*; raw Ruby plugin regexes/URLs/MD5s remain in the tarball and are authoritative. Active `plugins/` (1,834) indexed; 30 `plugins-disabled/` not indexed. 13 plugins lack a description and 257 lack a website in upstream.")
    A("5. **wafw00f signatures** are extracted safely with `ast.literal_eval` from plugin `matchHeader`/`matchCookie`/`matchContent`/`matchStatus`/`matchReason` calls (all literal arguments validated; 172 plugins, 0 parse errors). All are vendor-detection probes, not payloads.")
    A("6. **Fingerprint merge is exact-key only** (casefold + whitespace collapse; WAF trailing vendor qualifier stripped). Different names for the same product across sources are not fuzzy-merged. Check all source payloads per record before relying on a single canonical name.")
    A("7. **cdncheck ranges are large** (116,097 cloud CIDR entries; 7,737 CDN; 1,146 WAF; 109 CNAME entries). CIDR validity was checked; semantics are provider attribution, not ownership proof. `common` entries are CNAME-like suffixes, not IP ranges.")
    A("8. **Category assignment is heuristic and source-oriented.** Each source has one primary category (some tokens may belong to multiple categories across sources); category totals therefore overlap. The union file is deduped across all sources. Category names are not upstream labels.")
    A("9. **Wordlist normalization** strips a single leading/trailing slash, drops blank/comment/slash-only and control-character tokens, preserves internal spaces (human-readable DirBuster entries) and case/query/percent-encoding. Raw files remain byte-identical; use them when exact formatting matters. Very long (>4096) or control-character lines (if any) are counted in `wordlist_stats.json` and excluded from normalized labels.")
    A("10. **Wordlist line counts vs Assetnote index:** per-file deltas are recorded in `wordlist_stats.json`; raw splitlines may differ from the site's Line Count by trailing blank lines. No content was edited.")
    A("11. **GitHub API rate limits** apply to unauthenticated metadata calls; candidate license probes succeeded at build time, but a later `--probe` run may receive HTTP 403 and record it as such. Saved probe JSON is reused by default, so offline regeneration stays deterministic.")
    A("12. **Raw budget interpretation:** budget check covers the whole `raw/deep-wordlists` tree (payload + provenance + probes + sidecars) = " + f"{tree_bytes:,} B" + " ≤ 262,144,000 B. Normalized outputs are derived and regenerable, not counted against the raw budget.")
    A("13. **No accounts/API keys** were used. `web_search` was unavailable (HTTP 402) and GitHub search was rate-limited intermittently; discovery/licence facts come from live raw/GitHub API/Codeload probes and downloaded files. Gated-API candidate check: Wappalyzer's official `api.wappalyzer.com/v2/technologies/` returned JSON on anonymous GET (~1.5 MB) while HEAD returned 403 and response headers advertise `x-api-key`/payment fields; it was rejected for unclear redistribution terms and replaced by the open enthec/webappanalyzer fork.")
    A("")
    A("## 11. Files delivered (all within task-7 write scope)")
    A("")
    A("```")
    A("raw/deep-wordlists/provenance.jsonl                 # one provenance record per raw file (URL, status, bytes, sha256, licence, timestamps)")
    A("raw/deep-wordlists/PROVENANCE.json                  # dataset roll-up + licence evidence")
    A("raw/deep-wordlists/probes.jsonl                     # live candidate probes (rejected/alternative/scope-excluded + licence evidence)")
    A("raw/deep-wordlists/<dataset>/PROVENANCE.json        # per-dataset sidecar")
    A("raw/deep-wordlists/<dataset>/...                    # byte-identical upstream files (typo note: see raw/deep-wordlists/ path)")
    A("normalized/deep-wordlists/wordlists/*.txt.gz       # 10 category lists + all_labels.txt.gz (deduped, sorted)")
    A("normalized/deep-wordlists/fingerprints.json.gz     # unified technology fingerprint index")
    A("normalized/deep-wordlists/fingerprints.csv.gz      # compact one-row-per-record CSV index")
    A("normalized/deep-wordlists/tech_names.txt.gz        # sorted unique canonical technology names")
    A("normalized/deep-wordlists/wordlist_stats.json      # per-source + per-category + union counts and rules")
    A("normalized/deep-wordlists/fingerprint_stats.json   # source + unified fingerprint statistics")
    A("normalized/deep-wordlists/summary.json             # machine-readable roll-up")
    A("normalized/deep-wordlists/manifest.json            # normalized file manifest with bytes/sha256/counts")
    A("scripts/collect_deep_wordlists.py                  # stdlib-only rerunnable collector/normalizer/verifier")
    A("reports/deep-wordlists.md                         # this report")
    A("```")
    A("")
    A("_Build/report generated by `scripts/collect_deep_wordlists.py`; raw snapshot times and per-file ETags/Last-Modified are in provenance._")
    # Fix the typo note line to point to real path without leaving a misleading path in the listing.
    text = "\n".join(L) + "\n"
    text = text.replace("raw/deep-wordlists/<dataset>/PROVENANCE.json        # per-dataset sidecar\nraw/deep-wordlists/<dataset>/...                    # byte-identical upstream files (typo note: see raw/deep-wordlists/ path)", "raw/deep-wordlists/<dataset>/PROVENANCE.json        # per-dataset sidecar\nraw/deep-wordlists/<dataset>/...                    # byte-identical upstream files")
    return text


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Collect normalize and verify deep recon wordlists + technology fingerprints (task-7).")
    ap.add_argument("--refresh", action="store_true", help="re-download every raw artifact from upstream (updates provenance and fetched_at).")
    ap.add_argument("--probe", action="store_true", help="re-run live candidate/rejection probes (HEAD/GET; updates probes.jsonl).")
    args = ap.parse_args(argv)

    RAW_DIR.mkdir(parents=True, exist_ok=True)
    NORM_DIR.mkdir(parents=True, exist_ok=True)
    (ROOT / "reports").mkdir(parents=True, exist_ok=True)

    print("[1/6] raw fetch/verify ...", flush=True)
    records, raw_agg = fetch_all_raw(refresh=args.refresh)

    print("[2/6] candidate probes ...", flush=True)
    if args.probe or not PROBES_JSONL.exists():
        probes = run_probes()
    else:
        probes = load_probes()
        print(f"  reusing {len(probes)} saved probe records from raw/deep-wordlists/probes.jsonl", flush=True)

    print("[3/6] normalize wordlists ...", flush=True)
    wordlist_stats, _ = norm_wordlists(records)
    print(f"  wordlist sources={wordlist_stats['totals']['sources']} raw_lines={wordlist_stats['totals']['raw_lines']:,} "
          f"union={wordlist_stats['union']['unique_labels']:,}", flush=True)

    print("[4/6] normalize fingerprints ...", flush=True)
    fp_stats, _ = normalize_fingerprints(records)
    print(f"  fingerprint records={fp_stats['unified']['records']:,} signatures={fp_stats['unified']['total_signature_entries']:,}", flush=True)

    # Initial verification (raw + normalized data files + probes).
    verification = verify_all(records, wordlist_stats, fp_stats, probes)
    tree_bytes_now = sum(p.stat().st_size for p in RAW_DIR.rglob("*") if p.is_file())
    verification["raw_tree_bytes"] = tree_bytes_now

    # Summary object (written before manifest so manifest hashes it)
    now = utc_now()
    raw_by_ds = {}
    for ds in DATASETS:
        files = [r for r in records if r["dataset"] == ds]
        raw_by_ds[ds] = {
            "files": len(files),
            "payload_bytes": sum(r["bytes"] for r in files),
            "license": DATASETS[ds]["license"],
            "license_url": DATASETS[ds]["license_url"],
            "license_evidence": DATASETS[ds]["license_evidence"],
        }
    summary = {
        "schema_version": 1,
        "name": "recon-dataset / deep-wordlists",
        "task": "task-7",
        "generated_at_utc": now,
        "scope": {
            "raw": "raw/deep-wordlists/",
            "normalized": "normalized/deep-wordlists/",
            "script": "scripts/collect_deep_wordlists.py",
            "report": "reports/deep-wordlists.md",
        },
        "raw": {
            "payload_files": len(records),
            "payload_bytes": sum(r["bytes"] for r in records),
            "tree_bytes": tree_bytes_now,
            "budget_bytes": RAW_BUDGET_BYTES,
            "budget_ok": tree_bytes_now <= RAW_BUDGET_BYTES,
            "datasets": raw_by_ds,
        },
        "wordlists": {
            "sources": wordlist_stats["totals"]["sources"],
            "raw_lines": wordlist_stats["totals"]["raw_lines"],
            "accepted_label_lines": wordlist_stats["totals"]["accepted_label_lines"],
            "skipped_lines": {k: wordlist_stats["totals"].get(k, 0) for k in ("blank_lines", "comment_lines", "slash_only_lines", "control_character_lines", "too_long_lines")},
            "union_unique_labels": wordlist_stats["union"]["unique_labels"],
            "union_unique_labels_casefold": wordlist_stats["union"]["unique_labels_casefold"],
            "union_output": wordlist_stats["union"]["output"],
            "categories": {
                k: {"sources": v["sources"], "accepted_label_lines": v["accepted_label_lines"],
                    "unique_labels": v["unique_labels"], "unique_labels_casefold": v["unique_labels_casefold"],
                    "bytes_gz": v["bytes_gz"], "sha256": v["sha256"], "output": v["output"]}
                for k, v in wordlist_stats["categories"].items()
            },
            "wordlist_stats_file": "normalized/deep-wordlists/wordlist_stats.json",
        },
        "fingerprints": {
            "unified_records": fp_stats["unified"]["records"],
            "source_record_counts": fp_stats["unified"]["source_record_counts"],
            "records_with_signatures": fp_stats["unified"]["records_with_signatures"],
            "total_signature_entries": fp_stats["unified"]["total_signature_entries"],
            "total_signature_unique_names": fp_stats["outputs"]["tech_names.txt.gz"]["lines"],
            "source_licenses": {k: v.get("license") for k, v in fp_stats["sources"].items()},
            "fingerprint_stats_file": "normalized/deep-wordlists/fingerprint_stats.json",
            "outputs": fp_stats["outputs"],
        },
        "probes": {
            "records": len(probes),
            "by_decision": dict(Counter(p["decision"] for p in probes)),
            "by_status": dict(Counter(str(p["http_status"]) for p in probes)),
            "file": "raw/deep-wordlists/probes.jsonl",
        },
        "verification": verification,
        "normalized_manifest": "normalized/deep-wordlists/manifest.json",
    }
    write_json(NORM_DIR / "summary.json", summary)

    print("[5/6] manifest/verification ...", flush=True)
    verification["normalized_files_verified"] = None
    manifest = build_manifest(records, wordlist_stats, fp_stats, probes, verification)
    verify_manifest()
    # After manifest write, update summary verification with normalized_files_verified then rebuild manifest once
    # (so manifest hash of summary and summary count both remain consistent).
    verification["normalized_files_verified"] = len(manifest["normalized_files"])  # all listed normalized files (manifest excludes itself)
    summary["verification"] = verification
    write_json(NORM_DIR / "summary.json", summary)
    manifest = build_manifest(records, wordlist_stats, fp_stats, probes, verification)
    verify_manifest()

    # write report after manifest and verify it exists
    report_now = utc_now()
    report_text = build_report(records, raw_agg, wordlist_stats, fp_stats, probes, summary, manifest, report_now)
    REPORT_PATH.write_text(report_text, encoding="utf-8")

    # Final quick assertions
    final_manifest = json.loads((NORM_DIR / "manifest.json").read_text(encoding="utf-8"))
    verify_manifest()
    assert REPORT_PATH.is_file() and REPORT_PATH.stat().st_size > 1000
    assert sum(1 for _ in json_lines(PROV_JSONL)) == len(records)
    assert sum(1 for _ in json_lines(PROBES_JSONL)) == len(probes)
    print(f"[6/6] PASS — raw files={len(records)}, payload={sum(r['bytes'] for r in records):,} B, "
          f"raw tree={tree_bytes_now:,} B, wordlist union={wordlist_stats['union']['unique_labels']:,}, "
          f"fingerprint records={fp_stats['unified']['records']:,}, probes={len(probes)}", flush=True)
    print(f"report: {REPORT_PATH} ({REPORT_PATH.stat().st_size:,} B)", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
