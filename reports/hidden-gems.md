# Hidden gems — deep-source-only high-signal live bug-bounty hosts

**Generated (UTC):** 2026-12-24T16:34:41+00:00 · **lane:** `hidden-gems` · **script:** `scripts/build_hidden_gems.py`

These are high-signal in-scope bug-bounty hostnames that are **absent from the phase-1 easy sources** (Chaos 9,146,991 + CT snapshot 96,731 union), came from our deep phases (retired CT archives, Trickest Cloud SSL certificate scan, Argon 2018 / Common Crawl 2026 web graph / Trickest Inventory, Common Crawl 2025 web graph), are DNS-live with a public IP, answered an HTTP(S) homepage GET, and score highly for admin/login/dashboard/API-docs/CI-CD/observability/auth surfaces. Most hunters relying only on Chaos / current CT / common free subdomain tools will not have these strings.

## Counts

| Metric | Count |
|---|---:|
| Deep (phase 3–6) high-signal HTTP-probed rows | 14,282 |
| Deep rows with any HTTP response | 11,438 |
| Deep rows under wildcard-DNS roots | 2,574 |
| **Ranked hidden gems (score ≥ 8, answered, non-wildcard, non-generic)** | **389** |
| Top gems (score ≥ 15) | 52 |

By phase (ranked): phase 5 196, phase 3 130, phase 4 53, phase 6 10.

By status (ranked): 200 374, 403 9, 401 3, 302 3.

By category: admin_panel 160, login_portal 154, api_docs 54, cicd_observability 29, auth_required 12.

Top roots: `abb.com` 30, `vodafone.com` 21, `citrixworkspacesapi.net` 5, `portofantwerpbruges.com` 5, `dhl.com` 4, `moov.io` 4, `lpl.com` 4, `tmv.io` 4, `kkr.com` 4, `prudential.com` 4, `service-now.com` 4, `hpe.com` 3, `privateinternetaccess.com` 3, `vlerick.com` 3, `realestate.com.au` 3, `ups.com` 3, `vm.co.mz` 3, `daimlertruck.com` 3, `pclender.com` 3, `fiserv.dev` 3, `exlibrisgroup.com` 3, `abb.com.cn` 3, `worldcoin.org` 3, `sqills.com` 2, `buhlergroup.com` 2, `lowes.com` 2, `unifiedid.com` 2, `x.ai` 2, `x.com` 2, `mtn.ng` 2, `privy.io` 2, `getsling.com` 2, `ripe.net` 2, `mintel.com` 2, `posti.fi` 2, `travelguard.com` 2, `horeko.com` 2, `sendgrid.com` 2, `myaspect.net` 2, `juniper.net` 2.

## Top 100 hidden gems

| # | Score | Hostname | Phase | HTTP | Title | Server / tech | Categories |
|---:|---:|---|---:|---:|---|---|---|
| 1 | 25 | `gitlab.semtech.com` | 5 | 200 | Sign in · GitLab | - / gitlab;recaptcha;login-page | login_portal;cicd_observability |
| 2 | 23 | `dev.gitlab.org` | 4 | 200 | Sign in · GitLab | nginx / nginx;gitlab;recaptcha;login-page | login_portal;cicd_observability |
| 3 | 22 | `confluence.sqills.com` | 5 | 200 | Log into Atlassian - Sqills Confluence | nginx / nginx;java;jquery;bootstrap;graphql;login-page | login_portal;cicd_observability;api_docs |
| 4 | 21 | `dashboard.pantheon.io` | 5 | 200 | Please Login - Pantheon Dashboard | nginx / nginx;jquery;bootstrap;zendesk;login-page;dashboard | admin_panel;login_portal |
| 5 | 21 | `git.devops.buhlergroup.com` | 3 | 200 | Sign in · GitLab | nginx / nginx;gitlab;recaptcha;login-page | login_portal;cicd_observability |
| 6 | 20 | `api.pub2.infomaniak.cloud` | 5 | 200 | Login - OpenStack Dashboard | Apache / apache;django;angular;login-page;dashboard | admin_panel;login_portal;cicd_observability |
| 7 | 20 | `portal.apim.lowes.com` | 3 | 200 | Home - Microsoft Azure API Management - developer portal | - / - | admin_panel;api_docs |
| 8 | 20 | `stage.developer.eu.mybuildings.abb.com` | 3 | 200 | Home - Microsoft Azure API Management - developer portal | - / - | admin_panel;api_docs |
| 9 | 19 | `admin.verifiedfan.ticketmaster.com` | 3 | 200 | Registration Admin | - / fastly;graphql | admin_panel;api_docs |
| 10 | 19 | `api.dev.shipmenttracking.iot.dhl.com` | 3 | 200 | XBUSHIPTRA.Web API Docs | - / azure;envoy;swagger | api_docs |
| 11 | 19 | `api.shipmenttracking.iot.dhl.com` | 3 | 200 | XBUSHIPTRA.Web API Docs | - / azure;envoy;swagger | api_docs |
| 12 | 19 | `api.tst.shipmenttracking.iot.dhl.com` | 3 | 200 | XBUSHIPTRA.Web API Docs | - / azure;envoy;swagger | api_docs |
| 13 | 19 | `grafana.kkr.cloud` | 5 | 200 | Grafana | cloudflare / cloudflare;grafana | cicd_observability |
| 14 | 19 | `grafana.oneplatform.vodafone.com` | 4 | 200 | Grafana | - / grafana | cicd_observability |
| 15 | 18 | `auth.portal.unifiedid.com` | 4 | 200 | Keycloak Administration Console | - / react | admin_panel |
| 16 | 18 | `console.x.ai` | 5 | 200 | Welcome — SpaceXSI API & Developer Tools for Grok / SpaceXSI Console | cloudflare / cloudflare;nextjs | admin_panel;api_docs |
| 17 | 18 | `dev.keycloak.aicloud.hpe.com` | 4 | 200 | Keycloak Administration Console | - / - | admin_panel |
| 18 | 17 | `api.pricerunner.com` | 5 | 200 | PriceRunner Gateway API - Swagger UI | envoy / cloudfront;envoy;aws;swagger | api_docs |
| 19 | 17 | `dashboard.partnerlogin.redis.io` | 5 | 200 | Partner Dashboard - Redis | Google Frontend / express;powered-by:express;dashboard | admin_panel |
| 20 | 17 | `partner.hpe.com` | 3 | 200 | Sign in - HPE Partner Portal | Apache / imperva;apache;java;react;login-page | admin_panel;login_portal |
| 21 | 17 | `partners.identityforce.com` | 4 | 200 | Login / IDF Partner Portal | Apache / apache;aws-alb;login-page | admin_panel;login_portal |
| 22 | 17 | `portal.privateinternetaccess.com` | 5 | 200 | Log In to Private Internet Access VPN / Private Internet Access | cloudflare / cloudflare;nextjs;login-page | login_portal |
| 23 | 16 | `admin.app.hyland.eu` | 5 | 200 | Admin Portal - Content Innovation Cloud | - / - | admin_panel |
| 24 | 16 | `admin.fiserv.com` | 5 | 200 | Admin Portal / First Data | - / jquery | admin_panel |
| 25 | 16 | `admin.login.vlerick.com` | 5 | 200 | Administrator Portal / TrustBuilder | Unknown / - | admin_panel |
| 26 | 16 | `console.src.developer.discover.com` | 3 | 200 | Developer Portal | - / cloudfront;aws;nextjs | admin_panel;api_docs |
| 27 | 16 | `console.x.com` | 5 | 200 | Developer Console | cloudflare envoy / cloudflare;fastly;envoy;nextjs | admin_panel;api_docs |
| 28 | 16 | `dashboard.bridge.xyz` | 5 | 200 | Bridge Dashboard | - / cloudfront;nextjs;powered-by:next.js;aws;dashboard | admin_panel |
| 29 | 16 | `dashboard.eyewa.com` | 5 | 200 | Eyewa Dashboards | - / nextjs;powered-by:next.js;dashboard | admin_panel |
| 30 | 16 | `dashboard.mtn.ng` | 5 | 200 | MTN - Dashboard / MTN Dashboard | nginx / nginx;nextjs;powered-by:next.js;dashboard | admin_panel |
| 31 | 16 | `dashboard.privy.io` | 5 | 200 | Dashboard · Privy | cloudflare / cloudflare;vercel;nextjs;dashboard | admin_panel |
| 32 | 16 | `login.developer.anduril.com` | 5 | 200 | Anduril Developers - Sign In | nginx / nginx;login-page | login_portal;api_docs |
| 33 | 15 | `admin.chatbots.abb.com` | 3 | 200 | Richard content management portal | Microsoft-IIS/10.0 / iis;aspnet;powered-by:asp.net | admin_panel |
| 34 | 15 | `admin.dev.chatbots.abb.com` | 3 | 200 | Richard content management portal | Microsoft-IIS/10.0 / iis;aspnet;powered-by:asp.net | admin_panel |
| 35 | 15 | `api.callroute.io` | 6 | 200 | SwaggerUI | - / cloudfront;aws;swagger | api_docs |
| 36 | 15 | `api.getsling.com` | 5 | 200 | Swagger UI | cloudflare / cloudflare;swagger | api_docs |
| 37 | 15 | `api.leads.developersites.devlob-staging.realestate.com.au` | 5 | 200 | Login / REA Lead Management System | nginx / nginx;powered-by:cloud66;login-page | admin_panel;login_portal |
| 38 | 15 | `api.requirementyogi.com` | 5 | 200 | Swagger UI | - / swagger | api_docs |
| 39 | 15 | `api.tops.cbre.com.au` | 5 | 200 | Swagger UI | Kestrel / swagger | api_docs |
| 40 | 15 | `auth.privy.io` | 5 | 200 | Dashboard · Privy | cloudflare / cloudflare;vercel;nextjs;dashboard | admin_panel |
| 41 | 15 | `dashboard.ac500.abb.com` | 3 | 200 | Home Page - Fair Dashboard | Microsoft-IIS/10.0 / iis;aspnet;powered-by:asp.net;jquery;bootstrap;cl | admin_panel |
| 42 | 15 | `dashboard.cair.ups.com` | 4 | 200 | CAir Dashboard | - / dashboard | admin_panel |
| 43 | 15 | `dashboard.moov.io` | 4 | 200 | Moov Dashboard | cloudflare / cloudflare;dashboard | admin_panel |
| 44 | 15 | `dashboard.paystack.com` | 5 | 200 | Paystack Dashboard | cloudflare / cloudflare;cloudfront;aws;dashboard | admin_panel |
| 45 | 15 | `dashboard.rpki.localcert.ripe.net` | 5 | 200 | RPKI Dashboard | nginx / nginx;dashboard | admin_panel |
| 46 | 15 | `dashboard.rpki.ripe.net` | 5 | 200 | RPKI Dashboard | nginx / nginx;dashboard | admin_panel |
| 47 | 15 | `dashboard.unico.app` | 5 | 200 | Human Dashboard | cloudflare / cloudflare;dashboard | admin_panel |
| 48 | 15 | `login.paddle.com` | 5 | 200 | Paddle Login / Sign into your Paddle Account | cloudflare / cloudflare;cloudfront;aws;google-analytics;login-page | login_portal |
| 49 | 15 | `partner.citrixworkspacesapi.net` | 5 | 200 | Swagger UI | - / swagger | api_docs |
| 50 | 15 | `partner.thetradedesk.com` | 5 | 200 | Partner Portal | Kestrel / graphql | admin_panel;api_docs |
| 51 | 15 | `portal.eudi-hub.gov.de` | 5 | 200 | Dashboard / EUDI Hub | istio-envoy / envoy;nextjs;dashboard | admin_panel |
| 52 | 15 | `portal.mintel.com` | 3 | 200 | Mintel Portal / Log in | gunicorn / cloudfront;gunicorn;aws;login-page | admin_panel;login_portal |
| 53 | 14 | `admin.alternativa.film` | 5 | 200 | Strapi Admin | nginx/1.30.7 / nginx;powered-by:strapi <strapi.io> | admin_panel |
| 54 | 14 | `admin.droneportal-test.portofantwerpbruges.com` | 5 | 200 | Port Of Antwerp Admin | nginx / nginx | admin_panel |
| 55 | 14 | `admin.droneportal.portofantwerpbruges.com` | 5 | 200 | Port Of Antwerp Admin | - / - | admin_panel |
| 56 | 14 | `app.aurory.io` | 5 | 200 | Aurory Game Portal — Log In | - / cloudfront;nextjs;powered-by:next.js;aws;google-analytics;login-pa | admin_panel;login_portal |
| 57 | 14 | `dev.developer.eu.mybuildings.abb.com` | 3 | 200 | Home - ABB Developer Portal | - / - | admin_panel;api_docs |
| 58 | 14 | `docs.mdr.bitdefender.com` | 5 | 200 | Swagger UI | nginx / nginx;swagger | api_docs |
| 59 | 14 | `internal.sentry.anduril.dev` | 3 | 200 | Sign In / Sentry | nginx / nginx;login-page | login_portal;cicd_observability |
| 60 | 14 | `nexus.vidaxl.org` | 3 | 200 | Nexus - Login | cloudflare / cloudflare;login-page | login_portal;cicd_observability |
| 61 | 14 | `portal.hypr.com` | 5 | 200 | Login / HYPR Control Center | - / login-page | admin_panel;login_portal |
| 62 | 14 | `portal.polderroof.com` | 5 | 200 | PolderRoof Dashboard | Google Frontend / google-analytics;dashboard | admin_panel |
| 63 | 14 | `portal.vision.torkglobal.com` | 5 | 200 | Tork - Admin portal | - / akamai | admin_panel |
| 64 | 14 | `secure.listings-prod.realestate.com.au` | 5 | 200 | Login Agent Administration - realestate.com.au | nginx / nginx;google-analytics;login-page | admin_panel;login_portal |
| 65 | 14 | `secure.realestate.com.au` | 3 | 200 | Login Agent Administration - realestate.com.au | nginx / nginx;google-analytics;login-page | admin_panel;login_portal |
| 66 | 14 | `stage.secureremote.abb.com` | 4 | 200 | Dispel / Dashboard | - / dashboard | admin_panel |
| 67 | 14 | `support.sqills.com` | 5 | 200 | Log into Atlassian - Sqills Jira | nginx / nginx;java;jquery;login-page | login_portal;cicd_observability |
| 68 | 14 | `uat.zoteria.vodafone.com` | 4 | 200 | Zoteria Admin Portal | Google Frontend / - | admin_panel |
| 69 | 13 | `admin.accept.evcharging.abb.com` | 5 | 200 | Login | - / aspnet;powered-by:asp.net;login-page | login_portal |
| 70 | 13 | `admin.dev.evcharging.abb.com` | 3 | 200 | Login | - / aspnet;powered-by:asp.net;login-page | login_portal |
| 71 | 13 | `admin.evcharging.abb.com` | 3 | 200 | Login | - / aspnet;powered-by:asp.net;login-page | login_portal |
| 72 | 13 | `admin.guia84.vm.co.mz` | 3 | 200 | Login | - / login-page | login_portal |
| 73 | 13 | `admin.mpesabytes.m-pesa.com` | 3 | 200 | Login | - / login-page | login_portal |
| 74 | 13 | `admin.postikuori.posti.fi` | 5 | 200 | Postikuori Admin | - / azure;nextjs;powered-by:next.js | admin_panel |
| 75 | 13 | `admin.stage.scrabble.withbuddies.com` | 5 | 200 | Log in | nginx / nginx;google-analytics;login-page | login_portal |
| 76 | 13 | `admin.testlab.evcharging.abb.com` | 5 | 200 | Login | - / aspnet;powered-by:asp.net;login-page | login_portal |
| 77 | 13 | `admin.tradedirect.lpl.com` | 3 | 200 | Login | cloudflare / cloudflare;login-page | login_portal |
| 78 | 13 | `admin.travelguard.com` | 4 | 200 | Login | Apache / cloudfront;apache;aws;aws-alb;jquery;cloudflare;login-page | login_portal |
| 79 | 13 | `admin.vodacom.co.tz` | 3 | 200 | Login | - / imperva;login-page | login_portal |
| 80 | 13 | `api.horeko.com` | 5 | 200 | Exact Horeko Api Help | cloudflare / cloudflare;aspnet;powered-by:asp.net;swagger | api_docs |
| 81 | 13 | `console.liferay.cloud` | 5 | 200 | Log in / Liferay Cloud | - / django;nextjs;login-page | login_portal |
| 82 | 13 | `core.citrixworkspacesapi.net` | 5 | 200 | Swagger UI | - / swagger | api_docs |
| 83 | 13 | `demo.ac500.abb.com` | 3 | 200 | Home Page - Fair Dashboard | Microsoft-IIS/10.0 / iis;aspnet;powered-by:asp.net;jquery;bootstrap;cl | admin_panel |
| 84 | 13 | `dev.sdp.daimlertruck.com` | 4 | 200 | SDP Dev - Sign In | nginx/1.31.9 / nginx;login-page | login_portal |
| 85 | 13 | `docs.bitvavo.com` | 5 | 200 | Crypto trading made simple / Bitvavo API Docs | cloudflare / cloudflare;envoy | api_docs |
| 86 | 13 | `help.merck.com` | 5 | 200 | SSO Login - The Source | snow_adc / angular;bootstrap;login-page | login_portal |
| 87 | 13 | `help.msd.com` | 5 | 200 | SSO Login - The Source | snow_adc / angular;bootstrap;login-page | login_portal |
| 88 | 13 | `jira.pclender.com` | 5 | 200 | Log into Atlassian - Mortgage Director | - / react;jquery;login-page | login_portal |
| 89 | 13 | `kb.t-mobile.com` | 3 | 200 | Login - Knowledge Portal | snow_adc / angular;bootstrap;login-page | admin_panel;login_portal |
| 90 | 13 | `login.staging.sendgrid.com` | 5 | 200 | login (staging) | AmazonS3 / cloudfront;aws;google-analytics;login-page | login_portal |
| 91 | 13 | `login.teamviewer.com` | 5 | 200 | TeamViewer Management Console | - / - | admin_panel |
| 92 | 13 | `partners.myaspect.net` | 6 | 200 | Login - Aspect Enterprise Solutions | - / login-page | login_portal |
| 93 | 13 | `registry.citrixworkspacesapi.net` | 5 | 200 | Swagger UI | - / swagger | api_docs |
| 94 | 13 | `report.zebra.com` | 4 | 200 | ZSP - Orders Dashboard | Google Frontend / nextjs;powered-by:next.js;dashboard | admin_panel |
| 95 | 13 | `sandbox.developer.plus.authorize.net` | 5 | 200 | Developer Center / Visa Acceptance for SMB Developer Portal | cloudflare / cloudflare;google-analytics | admin_panel;api_docs |
| 96 | 13 | `scheduler.citrixworkspacesapi.net` | 5 | 200 | Swagger UI | - / swagger | api_docs |
| 97 | 13 | `services.jlabs.juniper.net` | 3 | 200 | login_hpe_juniper - HPE Networking SE Lab Services Portal | snow_adc / angular;bootstrap;login-page | admin_panel;login_portal |
| 98 | 13 | `staging.vizlibwriteback.iview.vodafone.com` | 4 | 200 | VizlibManagementConsole | - / - | admin_panel |
| 99 | 13 | `status.mybuildings.abb.com` | 3 | 200 | myBUSCH-JAEGER / MyBuildings Cloud Status Dashboard Status | AtlassianEdge / cloudfront;aws;jquery;cloudflare;dashboard | admin_panel |
| 100 | 13 | `test.myaspect.net` | 4 | 200 | Login - Aspect Enterprise Solutions | - / aws-alb;login-page | login_portal |

## Files

- `normalized/hidden-gems/deep_high_signal_http.csv.gz` — 684,808 bytes, 14,282 rows
- `normalized/hidden-gems/gems_admin_panel.csv.gz` — 10,327 bytes, 160 rows
- `normalized/hidden-gems/gems_admin_panel.txt.gz` — 1,470 bytes, 160 rows
- `normalized/hidden-gems/gems_api_docs.csv.gz` — 3,951 bytes, 54 rows
- `normalized/hidden-gems/gems_api_docs.txt.gz` — 575 bytes, 54 rows
- `normalized/hidden-gems/gems_auth_required.csv.gz` — 1,122 bytes, 12 rows
- `normalized/hidden-gems/gems_auth_required.txt.gz` — 208 bytes, 12 rows
- `normalized/hidden-gems/gems_cicd_observability.csv.gz` — 2,446 bytes, 29 rows
- `normalized/hidden-gems/gems_cicd_observability.txt.gz` — 413 bytes, 29 rows
- `normalized/hidden-gems/gems_login_portal.csv.gz` — 12,044 bytes, 154 rows
- `normalized/hidden-gems/gems_login_portal.txt.gz` — 1,465 bytes, 154 rows
- `normalized/hidden-gems/hidden_gems_ranked.csv.gz` — 26,525 bytes, 389 rows
- `normalized/hidden-gems/hidden_gems_ranked_hostnames.txt.gz` — 3,369 bytes, 389 rows
- `normalized/hidden-gems/top_hidden_gems.csv.gz` — 3,888 bytes, 52 rows
- `normalized/hidden-gems/top_hidden_gems.txt.gz` — 587 bytes, 52 rows

## How to use / caveats

- Every host is a candidate from the 2026-12-21 scope snapshot — **not authorization to test**. Re-check current programme scope, exclusions and rules before any interaction.
- Scores are a prioritisation heuristic, not a vulnerability finding. A login page, admin panel, API docs page or Grafana dashboard is not a bug; test only within scope and follow programme rules.
- Titles/tech are heuristics from the first 64 KiB of the homepage and response headers. 401/403 responses are included as auth-required surfaces; generic cloud/CDN error pages are excluded.
- Hosts under wildcard-DNS roots were excluded from the ranked list (their DNS liveness is not evidence), though they remain in the full deep CSV flagged with `wildcard_root=1`.
- Hidden = absent from the phase-1 Chaos + CT snapshot union by construction (phases 3–6 were deduplicated against it); it does not mean the host is unknown to every other public source.
