#!/usr/bin/env python3
"""
VorteX | WG.DokoonData.cv — Standalone PC Scanner & Real-UDP Web Bridge (v4.0.0)
Zero external dependencies (Python 3.8+ standard library ONLY — no pip install needed).

Tests ALL 6 protocol modes per endpoint:
  - wg-standard : WireGuard Standard (Noise_IKpsk2)
  - awg-1.0     : AmneziaWG 1.0 (Jc/Jmin/Jmax junk + S1/S2 + H1-H4)
  - awg-1.5     : AmneziaWG 1.5 (TLS ClientHello I1 CPS + Junk + Noise_IKpsk2)
  - awg-2.0     : AmneziaWG 2.0 (Multi-stage I1/I2/I3 CPS + Junk + Noise_IKpsk2)
  - masque-h3   : MASQUE HTTP/3 over QUIC/UDP + RFC 5389 STUN Opener (PattN)
  - masque-h2   : MASQUE HTTP/2 over TLS 1.3 TCP/443 ALPN h2 (PattN Fallback)

Usage Examples:
  python VorteX_AWG_Probe.py                         (Scan WARP + MASQUE H3/H2 + STUN Opener + SNIs)
  python VorteX_AWG_Probe.py --masque                (Focus on MASQUE H3/H2 pools & PattN configs)
  python VorteX_AWG_Probe.py --bridge                (Start Local Real-UDP Bridge for WG.DokoonData.cv)
  python VorteX_AWG_Probe.py --stun 162.159.192.1:3478  (Custom STUN Opener server, or --stun off)
"""

import argparse
import base64
import concurrent.futures
import datetime
import hashlib
import json
import os
import random
import re
import socket
import ssl
import struct
import time
import urllib.parse
import urllib.request

ROUNDS = 2
TIMEOUT_SEC = 2.20
AWG_JC = 8
AWG_JMIN = 70
AWG_JMAX = 180
DEFAULT_STUN_SERVER = "162.159.192.1:3478"
DEFAULT_MASQUE_SNI = "consumer-masque.cloudflareclient.com"
DEFAULT_VERSIONS = ["wg-standard", "awg-1.0", "awg-1.5", "awg-2.0", "masque-h3", "masque-h2"]
MASQUE_TLS_PORTS = {443, 8443, 2053, 2083, 2087, 2096}
POISONED_IPS = {"10.10.34.34", "10.10.34.35", "10.10.34.36", "0.0.0.0", "127.0.0.1", "::1"}
WARP_PUBKEY_DEFAULT = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="

CANONICAL_WG_WARP_PORTS = [
    2408, 500, 1701, 4500, 854, 859, 864, 878, 880, 890, 891, 894, 903, 908, 928, 934,
    939, 942, 943, 945, 946, 955, 968, 987, 988, 1002, 1010, 1014, 1018, 1070, 1074, 1180,
    1387, 1843, 2371, 2506, 3138, 3476, 3581, 3854, 4177, 4198, 4233, 5279, 5956, 7103,
    7152, 7156, 7281, 7559, 8319, 8742, 8854, 8886,
]
ALL_WARP_CIDRS_V4 = json.loads(r"""["162.159.192.0/24","162.159.193.0/24","162.159.194.0/24","162.159.195.0/24","162.159.196.0/24","162.159.197.0/24","162.159.198.0/24","162.159.199.0/24","162.159.204.0/24","162.159.205.0/24","162.159.206.0/24","162.159.207.0/24","188.114.96.0/24","188.114.97.0/24","188.114.98.0/24","188.114.99.0/24","188.114.100.0/24","188.114.101.0/24","188.114.102.0/24","188.114.103.0/24","188.114.104.0/24","188.114.105.0/24","188.114.106.0/24","188.114.107.0/24","162.159.36.0/24","162.159.46.0/24","162.159.128.0/24","162.159.135.0/24","162.159.136.0/24","162.159.137.0/24","162.159.138.0/24"]""")
ALL_WARP_CIDRS_V6 = json.loads(r"""["2606:4700:d0::/48","2606:4700:d1::/48","2606:4700:100::/48","2606:4700:110::/48","2606:4700:4700::/48"]""")
MASQUE_CIDRS_V4 = json.loads(r"""["162.159.192.0/24","162.159.193.0/24","162.159.195.0/24","162.159.197.0/24","162.159.198.0/24","188.114.96.0/24","188.114.97.0/24","188.114.98.0/24","188.114.99.0/24","188.114.104.0/24","188.114.105.0/24","162.159.135.0/24","162.159.136.0/24","162.159.137.0/24","104.16.0.0/24","104.16.132.0/24","104.18.2.0/24","104.21.0.0/24","172.64.0.0/24","172.67.0.0/24"]""")
MASQUE_CIDRS_V6 = json.loads(r"""["2606:4700:d0::/48","2606:4700:d1::/48","2606:4700:110::/48"]""")
ALL_WARP_PORTS = json.loads(r"""[80,443,500,854,859,864,878,880,890,891,894,903,908,928,934,939,942,943,945,946,955,968,987,988,1002,1010,1014,1018,1070,1074,1180,1194,1387,1701,1843,2052,2053,2082,2083,2086,2087,2095,2096,2371,2408,2506,3138,3476,3478,3581,3854,4177,4198,4233,4500,5279,5349,5956,7103,7152,7156,7281,7559,8080,8319,8443,8742,8854,8880,8886,9443,10808,12345,51820,51821,51822,51823,51824,51825]""")
MASQUE_PORTS = json.loads(r"""[443,8443,2053,2083,2087,2096,500,1701,4500,2408,9443]""")
STUN_OPENER_SERVERS = json.loads(r"""["162.159.192.1:3478","stun.cloudflare.com:3478","188.114.96.1:3478","stun.l.google.com:19302","stun1.l.google.com:19302","stun.nextcloud.com:443","stun.sipgate.net:3478","stun.voip.blackberry.com:3478"]""")
SEED_ENDPOINTS = json.loads(r"""[{"ip":"162.159.192.10","port":2083,"source":"warp"},{"ip":"188.114.96.39","port":908,"source":"warp"},{"ip":"162.159.196.121","port":8443,"source":"warp"},{"ip":"188.114.97.241","port":2408,"source":"warp"},{"ip":"188.114.99.78","port":864,"source":"warp"},{"ip":"162.159.196.193","port":859,"source":"warp"},{"ip":"162.159.196.48","port":8886,"source":"warp"},{"ip":"188.114.98.83","port":859,"source":"warp"},{"ip":"188.114.96.19","port":880,"source":"warp"},{"ip":"188.114.99.114","port":1074,"source":"warp"},{"ip":"162.159.196.116","port":8886,"source":"warp"},{"ip":"188.114.96.103","port":4198,"source":"warp"},{"ip":"188.114.97.117","port":443,"source":"warp"},{"ip":"188.114.96.49","port":939,"source":"warp"},{"ip":"188.114.98.154","port":859,"source":"warp"},{"ip":"162.159.192.220","port":1074,"source":"warp"},{"ip":"188.114.97.130","port":859,"source":"warp"},{"ip":"188.114.97.223","port":7156,"source":"warp"},{"ip":"188.114.99.13","port":1074,"source":"warp"},{"ip":"188.114.96.82","port":859,"source":"warp"},{"ip":"162.159.196.211","port":2408,"source":"warp"},{"ip":"162.159.193.86","port":8443,"source":"warp"},{"ip":"188.114.98.62","port":878,"source":"warp"},{"ip":"188.114.99.48","port":8886,"source":"warp"},{"ip":"162.159.195.97","port":8443,"source":"warp"},{"ip":"188.114.98.30","port":2371,"source":"warp"},{"ip":"162.159.196.182","port":878,"source":"warp"},{"ip":"188.114.98.152","port":2371,"source":"warp"},{"ip":"188.114.99.54","port":500,"source":"warp"},{"ip":"188.114.97.147","port":7156,"source":"warp"},{"ip":"188.114.96.156","port":2408,"source":"warp"},{"ip":"162.159.195.3","port":878,"source":"warp"},{"ip":"188.114.98.199","port":2371,"source":"warp"},{"ip":"162.159.196.5","port":2408,"source":"warp"},{"ip":"188.114.97.177","port":4198,"source":"warp"},{"ip":"162.159.193.78","port":4198,"source":"warp"},{"ip":"162.159.196.42","port":1074,"source":"warp"},{"ip":"162.159.196.6","port":4500,"source":"warp"},{"ip":"188.114.99.114","port":939,"source":"warp"},{"ip":"162.159.196.73","port":8443,"source":"warp"},{"ip":"162.159.192.33","port":500,"source":"warp"},{"ip":"188.114.98.103","port":8443,"source":"warp"},{"ip":"162.159.192.94","port":878,"source":"warp"},{"ip":"188.114.96.28","port":908,"source":"warp"},{"ip":"162.159.192.56","port":7156,"source":"warp"},{"ip":"188.114.98.129","port":500,"source":"warp"},{"ip":"188.114.99.183","port":864,"source":"warp"},{"ip":"162.159.196.93","port":500,"source":"warp"},{"ip":"188.114.98.41","port":939,"source":"warp"},{"ip":"162.159.193.25","port":4500,"source":"warp"},{"ip":"188.114.96.63","port":908,"source":"warp"},{"ip":"162.159.193.11","port":500,"source":"warp"},{"ip":"162.159.193.145","port":7156,"source":"warp"},{"ip":"188.114.99.210","port":443,"source":"warp"},{"ip":"162.159.196.133","port":8443,"source":"warp"},{"ip":"188.114.97.113","port":4500,"source":"warp"},{"ip":"188.114.98.60","port":8443,"source":"warp"},{"ip":"162.159.195.196","port":443,"source":"warp"},{"ip":"162.159.192.248","port":859,"source":"warp"},{"ip":"188.114.99.136","port":443,"source":"warp"},{"ip":"162.159.196.22","port":2408,"source":"warp"},{"ip":"188.114.98.90","port":2371,"source":"warp"},{"ip":"162.159.193.169","port":1074,"source":"warp"},{"ip":"162.159.192.194","port":2408,"source":"warp"},{"ip":"162.159.196.89","port":939,"source":"warp"},{"ip":"188.114.97.148","port":2083,"source":"warp"},{"ip":"188.114.97.93","port":4500,"source":"warp"},{"ip":"162.159.195.153","port":8886,"source":"warp"},{"ip":"188.114.97.145","port":939,"source":"warp"},{"ip":"162.159.192.205","port":854,"source":"warp"},{"ip":"188.114.97.206","port":443,"source":"warp"},{"ip":"162.159.195.44","port":4198,"source":"warp"},{"ip":"188.114.97.103","port":864,"source":"warp"},{"ip":"188.114.99.71","port":1074,"source":"warp"},{"ip":"188.114.97.144","port":2408,"source":"warp"},{"ip":"162.159.193.31","port":8443,"source":"warp"},{"ip":"188.114.97.246","port":4198,"source":"warp"},{"ip":"162.159.195.120","port":1701,"source":"warp"},{"ip":"188.114.99.38","port":8886,"source":"warp"},{"ip":"188.114.97.23","port":880,"source":"warp"},{"ip":"188.114.98.243","port":500,"source":"masque"},{"ip":"188.114.97.84","port":1701,"source":"masque"},{"ip":"162.159.192.211","port":8443,"source":"masque"},{"ip":"162.159.195.10","port":2053,"source":"masque"},{"ip":"188.114.97.237","port":2083,"source":"masque"},{"ip":"188.114.97.210","port":443,"source":"masque"},{"ip":"162.159.197.174","port":500,"source":"masque"},{"ip":"188.114.96.210","port":2408,"source":"masque"},{"ip":"162.159.192.33","port":2408,"source":"masque"},{"ip":"188.114.97.2","port":2408,"source":"masque"},{"ip":"188.114.96.217","port":4500,"source":"masque"},{"ip":"162.159.193.233","port":8443,"source":"masque"},{"ip":"188.114.99.131","port":1701,"source":"masque"},{"ip":"188.114.99.252","port":2096,"source":"masque"},{"ip":"162.159.193.145","port":2087,"source":"masque"},{"ip":"188.114.99.174","port":1701,"source":"masque"},{"ip":"162.159.193.156","port":500,"source":"masque"},{"ip":"188.114.97.89","port":9443,"source":"masque"},{"ip":"188.114.98.128","port":2087,"source":"masque"},{"ip":"162.159.195.13","port":1701,"source":"masque"},{"ip":"188.114.99.248","port":2083,"source":"masque"},{"ip":"188.114.99.134","port":2053,"source":"masque"},{"ip":"162.159.195.135","port":2087,"source":"masque"},{"ip":"188.114.96.129","port":9443,"source":"masque"},{"ip":"162.159.192.78","port":2053,"source":"masque"},{"ip":"188.114.99.244","port":2083,"source":"masque"},{"ip":"188.114.97.219","port":443,"source":"masque"},{"ip":"188.114.99.250","port":500,"source":"masque"},{"ip":"162.159.192.147","port":443,"source":"masque"},{"ip":"162.159.197.28","port":2408,"source":"masque"},{"ip":"162.159.195.84","port":443,"source":"masque"},{"ip":"188.114.99.159","port":9443,"source":"masque"},{"ip":"188.114.96.80","port":2408,"source":"masque"},{"ip":"188.114.99.234","port":2083,"source":"masque"},{"ip":"188.114.99.220","port":1701,"source":"masque"},{"ip":"188.114.98.166","port":9443,"source":"masque"},{"ip":"162.159.197.216","port":443,"source":"masque"},{"ip":"188.114.98.230","port":2083,"source":"masque"},{"ip":"188.114.98.17","port":8443,"source":"masque"},{"ip":"162.159.193.239","port":443,"source":"masque"},{"ip":"162.159.197.165","port":500,"source":"masque"},{"ip":"162.159.192.31","port":8443,"source":"masque"},{"ip":"188.114.96.104","port":500,"source":"masque"},{"ip":"188.114.97.93","port":1701,"source":"masque"},{"ip":"162.159.195.81","port":2408,"source":"masque"},{"ip":"162.159.197.238","port":1701,"source":"masque"},{"ip":"162.159.192.155","port":8443,"source":"masque"},{"ip":"188.114.99.168","port":2083,"source":"masque"},{"ip":"188.114.96.229","port":2083,"source":"masque"},{"ip":"162.159.197.190","port":2408,"source":"masque"},{"ip":"188.114.96.15","port":8443,"source":"masque"},{"ip":"162.159.195.92","port":2053,"source":"masque"},{"ip":"188.114.99.221","port":8443,"source":"masque"},{"ip":"188.114.99.195","port":2408,"source":"masque"},{"ip":"162.159.192.135","port":1701,"source":"masque"},{"ip":"188.114.99.136","port":8443,"source":"masque"},{"ip":"188.114.96.240","port":2087,"source":"masque"},{"ip":"162.159.195.223","port":2408,"source":"masque"},{"ip":"188.114.96.24","port":443,"source":"masque"},{"ip":"162.159.192.24","port":2053,"source":"masque"}]""")
SNI_TARGETS = json.loads(r"""[{"hostname":"consumer-masque.cloudflareclient.com","targetIp":null,"port":443,"category":"masque-pattn"},{"hostname":"engage.cloudflareclient.com","targetIp":null,"port":443,"category":"masque-pattn"},{"hostname":"api.cloudflareclient.com","targetIp":null,"port":443,"category":"masque-pattn"},{"hostname":"zero-trust-client.cloudflareclient.com","targetIp":null,"port":443,"category":"masque-pattn"},{"hostname":"cloudflare-gateway.com","targetIp":null,"port":443,"category":"masque-pattn"},{"hostname":"masque.cloudflare.com","targetIp":null,"port":443,"category":"masque-pattn"},{"hostname":"connectivity.cloudflareclient.com","targetIp":null,"port":443,"category":"masque-pattn"},{"hostname":"cp.cloudflare.com","targetIp":null,"port":443,"category":"masque-pattn"},{"hostname":"speed.cloudflare.com","targetIp":null,"port":443,"category":"masque-pattn"},{"hostname":"one.one.one.one","targetIp":null,"port":443,"category":"masque-pattn"},{"hostname":"cloudflare-dns.com","targetIp":null,"port":443,"category":"masque-pattn"},{"hostname":"mozilla.cloudflare-dns.com","targetIp":null,"port":443,"category":"masque-pattn"},{"hostname":"dns.cloudflare.com","targetIp":null,"port":443,"category":"masque-pattn"},{"hostname":"cdn.cloudflare.net","targetIp":null,"port":443,"category":"masque-pattn"},{"hostname":"time.cloudflare.com","targetIp":null,"port":443,"category":"masque-pattn"},{"hostname":"workers.dev","targetIp":null,"port":443,"category":"masque-pattn"},{"hostname":"pages.dev","targetIp":null,"port":443,"category":"masque-pattn"},{"hostname":"icook.hk","targetIp":null,"port":443,"category":"masque-pattn"},{"hostname":"chatgpt.com","targetIp":null,"port":443,"category":"iran-cf-tested"},{"hostname":"www.chatgpt.com","targetIp":null,"port":443,"category":"iran-cf-tested"},{"hostname":"chat.openai.com","targetIp":null,"port":443,"category":"iran-cf-tested"},{"hostname":"ws.chatgpt.com","targetIp":null,"port":443,"category":"iran-cf-tested"},{"hostname":"android.chat.openai.com","targetIp":null,"port":443,"category":"iran-cf-tested"},{"hostname":"tcr9i.chat.openai.com","targetIp":null,"port":443,"category":"iran-cf-tested"},{"hostname":"cdn.oaistatic.com","targetIp":null,"port":443,"category":"iran-cf-tested"},{"hostname":"auth.openai.com","targetIp":null,"port":443,"category":"iran-cf-tested"},{"hostname":"grok.com","targetIp":null,"port":443,"category":"iran-cf-tested"},{"hostname":"chess.com","targetIp":null,"port":443,"category":"iran-cf-tested"},{"hostname":"cloudflareinsights.com","targetIp":null,"port":443,"category":"iran-cf-tested"},{"hostname":"hcaptcha.com","targetIp":null,"port":443,"category":"iran-cf-tested"},{"hostname":"js.hcaptcha.com","targetIp":null,"port":443,"category":"iran-cf-tested"},{"hostname":"newassets.hcaptcha.com","targetIp":null,"port":443,"category":"iran-cf-tested"},{"hostname":"elsevier.com","targetIp":null,"port":443,"category":"iran-cf-tested"},{"hostname":"sciencedirect.com","targetIp":null,"port":443,"category":"iran-cf-tested"},{"hostname":"researchgate.net","targetIp":null,"port":443,"category":"iran-cf-tested"},{"hostname":"scopus.com","targetIp":null,"port":443,"category":"iran-cf-tested"},{"hostname":"tandfonline.com","targetIp":null,"port":443,"category":"iran-cf-tested"},{"hostname":"springer.com","targetIp":null,"port":443,"category":"iran-cf-tested"},{"hostname":"link.springer.com","targetIp":null,"port":443,"category":"iran-cf-tested"},{"hostname":"onlinelibrary.wiley.com","targetIp":null,"port":443,"category":"iran-cf-tested"},{"hostname":"nature.com","targetIp":null,"port":443,"category":"iran-cf-tested"},{"hostname":"mdpi.com","targetIp":null,"port":443,"category":"iran-cf-tested"},{"hostname":"dl.acm.org","targetIp":null,"port":443,"category":"iran-cf-tested"},{"hostname":"sagepub.com","targetIp":null,"port":443,"category":"iran-cf-tested"},{"hostname":"jstor.org","targetIp":null,"port":443,"category":"iran-cf-tested"},{"hostname":"orcid.org","targetIp":null,"port":443,"category":"iran-cf-tested"},{"hostname":"semanticscholar.org","targetIp":null,"port":443,"category":"iran-cf-tested"},{"hostname":"qaraati.ir","targetIp":null,"port":443,"category":"iran-cf-tested"},{"hostname":"iranva.ir","targetIp":null,"port":443,"category":"iran-cf-tested"},{"hostname":"masterwow.ir","targetIp":null,"port":443,"category":"iran-cf-tested"},{"hostname":"tgju.org","targetIp":null,"port":443,"category":"iran-cf-tested"},{"hostname":"soft98.ir","targetIp":null,"port":443,"category":"iran-cf-tested"},{"hostname":"zoomit.ir","targetIp":null,"port":443,"category":"iran-cf-tested"},{"hostname":"time.ir","targetIp":null,"port":443,"category":"iran-cf-tested"},{"hostname":"shecan.ir","targetIp":null,"port":443,"category":"iran-cf-tested"},{"hostname":"403.online","targetIp":null,"port":443,"category":"iran-cf-tested"},{"hostname":"app.hubspot.com","targetIp":null,"port":443,"category":"iran-cf-tested"},{"hostname":"ilovepdf.com","targetIp":null,"port":443,"category":"iran-cf-tested"},{"hostname":"github.com","targetIp":null,"port":443,"category":"iran-cf-tested"},{"hostname":"hyundai.com","targetIp":null,"port":443,"category":"iran-cf-tested"},{"hostname":"verizon.com","targetIp":null,"port":443,"category":"iran-cf-tested"},{"hostname":"sourceforge.net","targetIp":null,"port":443,"category":"iran-cf-tested"},{"hostname":"speedtest.net","targetIp":null,"port":443,"category":"iran-cf-tested"},{"hostname":"speedtest.org","targetIp":null,"port":443,"category":"iran-cf-tested"},{"hostname":"npmjs.com","targetIp":null,"port":443,"category":"iran-cf-tested"},{"hostname":"yahoo.com","targetIp":null,"port":443,"category":"iran-cf-tested"},{"hostname":"www.cloudflare.net","targetIp":null,"port":443,"category":"iran-cf-tested"},{"hostname":"cfl.re","targetIp":null,"port":443,"category":"iran-cf-tested"},{"hostname":"workers.cloudflare.com","targetIp":null,"port":443,"category":"iran-cf-tested"},{"hostname":"www.icook.tw","targetIp":null,"port":443,"category":"iran-cf-tested"},{"hostname":"www.shopify.com","targetIp":null,"port":443,"category":"iran-cf-tested"},{"hostname":"www.zscaler.com","targetIp":null,"port":443,"category":"iran-cf-tested"},{"hostname":"www.f5.com","targetIp":null,"port":443,"category":"iran-cf-tested"},{"hostname":"www.grammarly.com","targetIp":null,"port":443,"category":"iran-cf-tested"},{"hostname":"www.tradingview.com","targetIp":null,"port":443,"category":"iran-cf-tested"},{"hostname":"www.investing.com","targetIp":null,"port":443,"category":"iran-cf-tested"},{"hostname":"www.cloudflare.com","targetIp":null,"port":443,"category":"cloudflare"},{"hostname":"cdnjs.cloudflare.com","targetIp":null,"port":443,"category":"cloudflare"},{"hostname":"dash.cloudflare.com","targetIp":null,"port":443,"category":"cloudflare"},{"hostname":"blog.cloudflare.com","targetIp":null,"port":443,"category":"cloudflare"},{"hostname":"developers.cloudflare.com","targetIp":null,"port":443,"category":"cloudflare"},{"hostname":"radar.cloudflare.com","targetIp":null,"port":443,"category":"cloudflare"},{"hostname":"community.cloudflare.com","targetIp":null,"port":443,"category":"cloudflare"},{"hostname":"support.cloudflare.com","targetIp":null,"port":443,"category":"cloudflare"},{"hostname":"challenges.cloudflare.com","targetIp":null,"port":443,"category":"cloudflare"},{"hostname":"api.cloudflare.com","targetIp":null,"port":443,"category":"cloudflare"},{"hostname":"www.cloudflarestatus.com","targetIp":null,"port":443,"category":"cloudflare"},{"hostname":"r2.cloudflarestorage.com","targetIp":null,"port":443,"category":"cloudflare"},{"hostname":"trycloudflare.com","targetIp":null,"port":443,"category":"cloudflare"},{"hostname":"www.cfdata.org","targetIp":null,"port":443,"category":"cloudflare"},{"hostname":"www.cf-ipfs.com","targetIp":null,"port":443,"category":"cloudflare"},{"hostname":"cloudflare-ech.com","targetIp":null,"port":443,"category":"cloudflare"},{"hostname":"arvancloud.ir","targetIp":null,"port":443,"category":"iran-whitelist"},{"hostname":"www.arvancloud.ir","targetIp":null,"port":443,"category":"iran-whitelist"},{"hostname":"napi.arvancloud.ir","targetIp":null,"port":443,"category":"iran-whitelist"},{"hostname":"www.digikala.com","targetIp":null,"port":443,"category":"iran-whitelist"},{"hostname":"www.aparat.com","targetIp":null,"port":443,"category":"iran-whitelist"},{"hostname":"www.divar.ir","targetIp":null,"port":443,"category":"iran-whitelist"},{"hostname":"snapp.ir","targetIp":null,"port":443,"category":"iran-whitelist"},{"hostname":"app.snapp.ir","targetIp":null,"port":443,"category":"iran-whitelist"},{"hostname":"zibal.ir","targetIp":null,"port":443,"category":"iran-whitelist"},{"hostname":"derak.cloud","targetIp":null,"port":443,"category":"iran-whitelist"},{"hostname":"shaparak.ir","targetIp":null,"port":443,"category":"iran-whitelist"},{"hostname":"www.filimo.com","targetIp":null,"port":443,"category":"iran-whitelist"},{"hostname":"www.namava.ir","targetIp":null,"port":443,"category":"iran-whitelist"},{"hostname":"cafebazaar.ir","targetIp":null,"port":443,"category":"iran-whitelist"},{"hostname":"myket.ir","targetIp":null,"port":443,"category":"iran-whitelist"},{"hostname":"torob.com","targetIp":null,"port":443,"category":"iran-whitelist"},{"hostname":"www.parspack.com","targetIp":null,"port":443,"category":"iran-whitelist"},{"hostname":"irancell.ir","targetIp":null,"port":443,"category":"iran-whitelist"},{"hostname":"mci.ir","targetIp":null,"port":443,"category":"iran-whitelist"},{"hostname":"shatel.ir","targetIp":null,"port":443,"category":"iran-whitelist"},{"hostname":"www.varzesh3.com","targetIp":null,"port":443,"category":"iran-whitelist"},{"hostname":"www.telewebion.com","targetIp":null,"port":443,"category":"iran-whitelist"},{"hostname":"sotoon.ir","targetIp":null,"port":443,"category":"iran-whitelist"},{"hostname":"abrak.ir","targetIp":null,"port":443,"category":"iran-whitelist"},{"hostname":"www.microsoft.com","targetIp":null,"port":443,"category":"microsoft"},{"hostname":"login.microsoftonline.com","targetIp":null,"port":443,"category":"microsoft"},{"hostname":"azure.microsoft.com","targetIp":null,"port":443,"category":"microsoft"},{"hostname":"portal.azure.com","targetIp":null,"port":443,"category":"microsoft"},{"hostname":"download.visualstudio.microsoft.com","targetIp":null,"port":443,"category":"microsoft"},{"hostname":"update.microsoft.com","targetIp":null,"port":443,"category":"microsoft"},{"hostname":"download.microsoft.com","targetIp":null,"port":443,"category":"microsoft"},{"hostname":"teams.microsoft.com","targetIp":null,"port":443,"category":"microsoft"},{"hostname":"www.office.com","targetIp":null,"port":443,"category":"microsoft"},{"hostname":"outlook.office365.com","targetIp":null,"port":443,"category":"microsoft"},{"hostname":"www.bing.com","targetIp":null,"port":443,"category":"microsoft"},{"hostname":"www.xbox.com","targetIp":null,"port":443,"category":"microsoft"},{"hostname":"www.msn.com","targetIp":null,"port":443,"category":"microsoft"},{"hostname":"www.linkedin.com","targetIp":null,"port":443,"category":"microsoft"},{"hostname":"learn.microsoft.com","targetIp":null,"port":443,"category":"microsoft"},{"hostname":"code.visualstudio.com","targetIp":null,"port":443,"category":"microsoft"},{"hostname":"storeedgefd.dsx.mp.microsoft.com","targetIp":null,"port":443,"category":"microsoft"},{"hostname":"assets.msn.com","targetIp":null,"port":443,"category":"microsoft"},{"hostname":"graph.microsoft.com","targetIp":null,"port":443,"category":"microsoft"},{"hostname":"www.skype.com","targetIp":null,"port":443,"category":"microsoft"},{"hostname":"cdn.jsdelivr.net","targetIp":null,"port":443,"category":"cdn"},{"hostname":"www.fastly.com","targetIp":null,"port":443,"category":"cdn"},{"hostname":"www.akamai.com","targetIp":null,"port":443,"category":"cdn"},{"hostname":"unpkg.com","targetIp":null,"port":443,"category":"cdn"},{"hostname":"fonts.googleapis.com","targetIp":null,"port":443,"category":"cdn"},{"hostname":"ajax.googleapis.com","targetIp":null,"port":443,"category":"cdn"},{"hostname":"esm.sh","targetIp":null,"port":443,"category":"cdn"},{"hostname":"static.cloudflareinsights.com","targetIp":null,"port":443,"category":"cdn"},{"hostname":"cdn.statically.io","targetIp":null,"port":443,"category":"cdn"},{"hostname":"code.jquery.com","targetIp":null,"port":443,"category":"cdn"},{"hostname":"maxcdn.bootstrapcdn.com","targetIp":null,"port":443,"category":"cdn"},{"hostname":"cdn.tailwindcss.com","targetIp":null,"port":443,"category":"cdn"},{"hostname":"cdn.shopify.com","targetIp":null,"port":443,"category":"cdn"},{"hostname":"global.ssl.fastly.net","targetIp":null,"port":443,"category":"cdn"},{"hostname":"a248.e.akamai.net","targetIp":null,"port":443,"category":"cdn"},{"hostname":"d1.awsstatic.com","targetIp":null,"port":443,"category":"cdn"},{"hostname":"www.bunny.net","targetIp":null,"port":443,"category":"cdn"},{"hostname":"www.keycdn.com","targetIp":null,"port":443,"category":"cdn"},{"hostname":"www.gcore.com","targetIp":null,"port":443,"category":"cdn"},{"hostname":"www.stackpath.com","targetIp":null,"port":443,"category":"cdn"},{"hostname":"cdn.ampproject.org","targetIp":null,"port":443,"category":"cdn"},{"hostname":"cdnjs.com","targetIp":null,"port":443,"category":"cdn"},{"hostname":"www.apple.com","targetIp":null,"port":443,"category":"apple"},{"hostname":"www.icloud.com","targetIp":null,"port":443,"category":"apple"},{"hostname":"swcdn.apple.com","targetIp":null,"port":443,"category":"apple"},{"hostname":"support.apple.com","targetIp":null,"port":443,"category":"apple"},{"hostname":"developer.apple.com","targetIp":null,"port":443,"category":"apple"},{"hostname":"itunes.apple.com","targetIp":null,"port":443,"category":"apple"},{"hostname":"apps.apple.com","targetIp":null,"port":443,"category":"apple"},{"hostname":"music.apple.com","targetIp":null,"port":443,"category":"apple"},{"hostname":"updates.cdn-apple.com","targetIp":null,"port":443,"category":"apple"},{"hostname":"is1-ssl.mzstatic.com","targetIp":null,"port":443,"category":"apple"},{"hostname":"gsp-ssl.ls.apple.com","targetIp":null,"port":443,"category":"apple"},{"hostname":"configuration.apple.com","targetIp":null,"port":443,"category":"apple"},{"hostname":"time.apple.com","targetIp":null,"port":443,"category":"apple"},{"hostname":"captive.apple.com","targetIp":null,"port":443,"category":"apple"},{"hostname":"www.cdn-apple.com","targetIp":null,"port":443,"category":"apple"},{"hostname":"metrics.icloud.com","targetIp":null,"port":443,"category":"apple"},{"hostname":"dl.google.com","targetIp":null,"port":443,"category":"google"},{"hostname":"www.gstatic.com","targetIp":null,"port":443,"category":"google"},{"hostname":"cloud.google.com","targetIp":null,"port":443,"category":"google"},{"hostname":"fonts.gstatic.com","targetIp":null,"port":443,"category":"google"},{"hostname":"www.googleapis.com","targetIp":null,"port":443,"category":"google"},{"hostname":"accounts.google.com","targetIp":null,"port":443,"category":"google"},{"hostname":"www.google.com","targetIp":null,"port":443,"category":"google"},{"hostname":"maps.googleapis.com","targetIp":null,"port":443,"category":"google"},{"hostname":"storage.googleapis.com","targetIp":null,"port":443,"category":"google"},{"hostname":"clients3.google.com","targetIp":null,"port":443,"category":"google"},{"hostname":"connectivitycheck.gstatic.com","targetIp":null,"port":443,"category":"google"},{"hostname":"android.clients.google.com","targetIp":null,"port":443,"category":"google"},{"hostname":"firebase.google.com","targetIp":null,"port":443,"category":"google"},{"hostname":"developers.google.com","targetIp":null,"port":443,"category":"google"},{"hostname":"translate.googleapis.com","targetIp":null,"port":443,"category":"google"},{"hostname":"safebrowsing.googleapis.com","targetIp":null,"port":443,"category":"google"},{"hostname":"update.googleapis.com","targetIp":null,"port":443,"category":"google"},{"hostname":"www.googletagmanager.com","targetIp":null,"port":443,"category":"google"},{"hostname":"s3.amazonaws.com","targetIp":null,"port":443,"category":"aws"},{"hostname":"aws.amazon.com","targetIp":null,"port":443,"category":"aws"},{"hostname":"www.amazon.com","targetIp":null,"port":443,"category":"aws"},{"hostname":"d2.awsstatic.com","targetIp":null,"port":443,"category":"aws"},{"hostname":"console.aws.amazon.com","targetIp":null,"port":443,"category":"aws"},{"hostname":"docs.aws.amazon.com","targetIp":null,"port":443,"category":"aws"},{"hostname":"images-na.ssl-images-amazon.com","targetIp":null,"port":443,"category":"aws"},{"hostname":"m.media-amazon.com","targetIp":null,"port":443,"category":"aws"},{"hostname":"status.aws.amazon.com","targetIp":null,"port":443,"category":"aws"},{"hostname":"checkip.amazonaws.com","targetIp":null,"port":443,"category":"aws"},{"hostname":"www.primevideo.com","targetIp":null,"port":443,"category":"aws"},{"hostname":"www.audible.com","targetIp":null,"port":443,"category":"aws"},{"hostname":"www.twitch.tv","targetIp":null,"port":443,"category":"aws"},{"hostname":"www.imdb.com","targetIp":null,"port":443,"category":"aws"},{"hostname":"raw.githubusercontent.com","targetIp":null,"port":443,"category":"dev"},{"hostname":"api.github.com","targetIp":null,"port":443,"category":"dev"},{"hostname":"gist.github.com","targetIp":null,"port":443,"category":"dev"},{"hostname":"objects.githubusercontent.com","targetIp":null,"port":443,"category":"dev"},{"hostname":"registry.npmjs.org","targetIp":null,"port":443,"category":"dev"},{"hostname":"www.npmjs.com","targetIp":null,"port":443,"category":"dev"},{"hostname":"pypi.org","targetIp":null,"port":443,"category":"dev"},{"hostname":"files.pythonhosted.org","targetIp":null,"port":443,"category":"dev"},{"hostname":"hub.docker.com","targetIp":null,"port":443,"category":"dev"},{"hostname":"registry-1.docker.io","targetIp":null,"port":443,"category":"dev"},{"hostname":"gitlab.com","targetIp":null,"port":443,"category":"dev"},{"hostname":"bitbucket.org","targetIp":null,"port":443,"category":"dev"},{"hostname":"pkg.go.dev","targetIp":null,"port":443,"category":"dev"},{"hostname":"proxy.golang.org","targetIp":null,"port":443,"category":"dev"},{"hostname":"crates.io","targetIp":null,"port":443,"category":"dev"},{"hostname":"rubygems.org","targetIp":null,"port":443,"category":"dev"},{"hostname":"packagist.org","targetIp":null,"port":443,"category":"dev"},{"hostname":"repo.maven.apache.org","targetIp":null,"port":443,"category":"dev"},{"hostname":"www.python.org","targetIp":null,"port":443,"category":"dev"},{"hostname":"nodejs.org","targetIp":null,"port":443,"category":"dev"},{"hostname":"stackoverflow.com","targetIp":null,"port":443,"category":"dev"},{"hostname":"store.steampowered.com","targetIp":null,"port":443,"category":"gaming"},{"hostname":"steamcommunity.com","targetIp":null,"port":443,"category":"gaming"},{"hostname":"cdn.cloudflare.steamstatic.com","targetIp":null,"port":443,"category":"gaming"},{"hostname":"steamcdn-a.akamaihd.net","targetIp":null,"port":443,"category":"gaming"},{"hostname":"www.epicgames.com","targetIp":null,"port":443,"category":"gaming"},{"hostname":"www.riotgames.com","targetIp":null,"port":443,"category":"gaming"},{"hostname":"www.ea.com","targetIp":null,"port":443,"category":"gaming"},{"hostname":"www.ubisoft.com","targetIp":null,"port":443,"category":"gaming"},{"hostname":"www.nvidia.com","targetIp":null,"port":443,"category":"gaming"},{"hostname":"download.nvidia.com","targetIp":null,"port":443,"category":"gaming"},{"hostname":"www.amd.com","targetIp":null,"port":443,"category":"gaming"},{"hostname":"www.intel.com","targetIp":null,"port":443,"category":"gaming"},{"hostname":"www.playstation.com","targetIp":null,"port":443,"category":"gaming"},{"hostname":"www.nintendo.com","targetIp":null,"port":443,"category":"gaming"},{"hostname":"www.blizzard.com","targetIp":null,"port":443,"category":"gaming"},{"hostname":"www.roblox.com","targetIp":null,"port":443,"category":"gaming"},{"hostname":"www.minecraft.net","targetIp":null,"port":443,"category":"gaming"},{"hostname":"www.faceit.com","targetIp":null,"port":443,"category":"gaming"},{"hostname":"www.yahoo.com","targetIp":null,"port":443,"category":"enterprise"},{"hostname":"mail.yahoo.com","targetIp":null,"port":443,"category":"enterprise"},{"hostname":"www.adobe.com","targetIp":null,"port":443,"category":"enterprise"},{"hostname":"www.samsung.com","targetIp":null,"port":443,"category":"enterprise"},{"hostname":"www.mi.com","targetIp":null,"port":443,"category":"enterprise"},{"hostname":"www.cisco.com","targetIp":null,"port":443,"category":"enterprise"},{"hostname":"www.oracle.com","targetIp":null,"port":443,"category":"enterprise"},{"hostname":"www.ibm.com","targetIp":null,"port":443,"category":"enterprise"},{"hostname":"www.sap.com","targetIp":null,"port":443,"category":"enterprise"},{"hostname":"www.dell.com","targetIp":null,"port":443,"category":"enterprise"},{"hostname":"www.hp.com","targetIp":null,"port":443,"category":"enterprise"},{"hostname":"www.lenovo.com","targetIp":null,"port":443,"category":"enterprise"},{"hostname":"www.asus.com","targetIp":null,"port":443,"category":"enterprise"},{"hostname":"www.sony.com","targetIp":null,"port":443,"category":"enterprise"},{"hostname":"www.huawei.com","targetIp":null,"port":443,"category":"enterprise"},{"hostname":"www.qualcomm.com","targetIp":null,"port":443,"category":"enterprise"},{"hostname":"www.vmware.com","targetIp":null,"port":443,"category":"enterprise"},{"hostname":"www.salesforce.com","targetIp":null,"port":443,"category":"enterprise"},{"hostname":"www.atlassian.com","targetIp":null,"port":443,"category":"enterprise"},{"hostname":"www.zoom.us","targetIp":null,"port":443,"category":"enterprise"},{"hostname":"www.hetzner.com","targetIp":null,"port":443,"category":"eu-cloud"},{"hostname":"console.hetzner.cloud","targetIp":null,"port":443,"category":"eu-cloud"},{"hostname":"www.ovhcloud.com","targetIp":null,"port":443,"category":"eu-cloud"},{"hostname":"www.digitalocean.com","targetIp":null,"port":443,"category":"eu-cloud"},{"hostname":"www.vultr.com","targetIp":null,"port":443,"category":"eu-cloud"},{"hostname":"www.linode.com","targetIp":null,"port":443,"category":"eu-cloud"},{"hostname":"www.scaleway.com","targetIp":null,"port":443,"category":"eu-cloud"},{"hostname":"www.contabo.com","targetIp":null,"port":443,"category":"eu-cloud"},{"hostname":"www.ionos.com","targetIp":null,"port":443,"category":"eu-cloud"},{"hostname":"www.upcloud.com","targetIp":null,"port":443,"category":"eu-cloud"},{"hostname":"www.netlify.com","targetIp":null,"port":443,"category":"eu-cloud"},{"hostname":"vercel.com","targetIp":null,"port":443,"category":"eu-cloud"},{"hostname":"render.com","targetIp":null,"port":443,"category":"eu-cloud"},{"hostname":"fly.io","targetIp":null,"port":443,"category":"eu-cloud"},{"hostname":"www.heroku.com","targetIp":null,"port":443,"category":"eu-cloud"},{"hostname":"www.rackspace.com","targetIp":null,"port":443,"category":"eu-cloud"},{"hostname":"www.debian.org","targetIp":null,"port":443,"category":"oss"},{"hostname":"deb.debian.org","targetIp":null,"port":443,"category":"oss"},{"hostname":"ubuntu.com","targetIp":null,"port":443,"category":"oss"},{"hostname":"archive.ubuntu.com","targetIp":null,"port":443,"category":"oss"},{"hostname":"archlinux.org","targetIp":null,"port":443,"category":"oss"},{"hostname":"fedoraproject.org","targetIp":null,"port":443,"category":"oss"},{"hostname":"www.kernel.org","targetIp":null,"port":443,"category":"oss"},{"hostname":"www.gnu.org","targetIp":null,"port":443,"category":"oss"},{"hostname":"www.mozilla.org","targetIp":null,"port":443,"category":"oss"},{"hostname":"addons.mozilla.org","targetIp":null,"port":443,"category":"oss"},{"hostname":"www.wikipedia.org","targetIp":null,"port":443,"category":"oss"},{"hostname":"upload.wikimedia.org","targetIp":null,"port":443,"category":"oss"},{"hostname":"letsencrypt.org","targetIp":null,"port":443,"category":"oss"},{"hostname":"www.openssl.org","targetIp":null,"port":443,"category":"oss"},{"hostname":"www.wireguard.com","targetIp":null,"port":443,"category":"oss"},{"hostname":"www.freebsd.org","targetIp":null,"port":443,"category":"oss"},{"hostname":"www.spotify.com","targetIp":null,"port":443,"category":"saas"},{"hostname":"www.netflix.com","targetIp":null,"port":443,"category":"saas"},{"hostname":"www.dropbox.com","targetIp":null,"port":443,"category":"saas"},{"hostname":"www.notion.so","targetIp":null,"port":443,"category":"saas"},{"hostname":"www.figma.com","targetIp":null,"port":443,"category":"saas"},{"hostname":"www.canva.com","targetIp":null,"port":443,"category":"saas"},{"hostname":"slack.com","targetIp":null,"port":443,"category":"saas"},{"hostname":"www.trello.com","targetIp":null,"port":443,"category":"saas"},{"hostname":"www.coursera.org","targetIp":null,"port":443,"category":"saas"},{"hostname":"www.udemy.com","targetIp":null,"port":443,"category":"saas"},{"hostname":"www.khanacademy.org","targetIp":null,"port":443,"category":"saas"},{"hostname":"www.duolingo.com","targetIp":null,"port":443,"category":"saas"},{"hostname":"www.booking.com","targetIp":null,"port":443,"category":"saas"},{"hostname":"www.airbnb.com","targetIp":null,"port":443,"category":"saas"},{"hostname":"www.ebay.com","targetIp":null,"port":443,"category":"saas"},{"hostname":"www.paypal.com","targetIp":null,"port":443,"category":"saas"},{"hostname":"www.speedtest.net","targetIp":null,"port":443,"category":"academic"},{"hostname":"fast.com","targetIp":null,"port":443,"category":"academic"},{"hostname":"www.ookla.com","targetIp":null,"port":443,"category":"academic"},{"hostname":"mirror.yandex.ru","targetIp":null,"port":443,"category":"academic"},{"hostname":"mirrors.aliyun.com","targetIp":null,"port":443,"category":"academic"},{"hostname":"mirrors.tuna.tsinghua.edu.cn","targetIp":null,"port":443,"category":"academic"},{"hostname":"www.mit.edu","targetIp":null,"port":443,"category":"academic"},{"hostname":"www.stanford.edu","targetIp":null,"port":443,"category":"academic"},{"hostname":"www.harvard.edu","targetIp":null,"port":443,"category":"academic"},{"hostname":"www.ox.ac.uk","targetIp":null,"port":443,"category":"academic"},{"hostname":"www.cam.ac.uk","targetIp":null,"port":443,"category":"academic"},{"hostname":"www.ieee.org","targetIp":null,"port":443,"category":"academic"},{"hostname":"arxiv.org","targetIp":null,"port":443,"category":"academic"},{"hostname":"www.w3.org","targetIp":null,"port":443,"category":"academic"},{"hostname":"www.jetbrains.com","targetIp":null,"port":443,"category":"china-russia-reality"},{"hostname":"www.stripe.com","targetIp":null,"port":443,"category":"china-russia-reality"},{"hostname":"www.datadoghq.com","targetIp":null,"port":443,"category":"china-russia-reality"},{"hostname":"www.sentry.io","targetIp":null,"port":443,"category":"china-russia-reality"},{"hostname":"www.postman.com","targetIp":null,"port":443,"category":"china-russia-reality"},{"hostname":"www.elastic.co","targetIp":null,"port":443,"category":"china-russia-reality"},{"hostname":"www.grafana.com","targetIp":null,"port":443,"category":"china-russia-reality"},{"hostname":"www.hashicorp.com","targetIp":null,"port":443,"category":"china-russia-reality"},{"hostname":"www.mongodb.com","targetIp":null,"port":443,"category":"china-russia-reality"},{"hostname":"redis.io","targetIp":null,"port":443,"category":"china-russia-reality"},{"hostname":"www.autodesk.com","targetIp":null,"port":443,"category":"china-russia-reality"},{"hostname":"www.mathworks.com","targetIp":null,"port":443,"category":"china-russia-reality"},{"hostname":"www.wolframalpha.com","targetIp":null,"port":443,"category":"china-russia-reality"},{"hostname":"www.cambridge.org","targetIp":null,"port":443,"category":"china-russia-reality"},{"hostname":"www.frontiersin.org","targetIp":null,"port":443,"category":"china-russia-reality"},{"hostname":"www.plos.org","targetIp":null,"port":443,"category":"china-russia-reality"},{"hostname":"www.siemens.com","targetIp":null,"port":443,"category":"china-russia-reality"},{"hostname":"www.bosch.com","targetIp":null,"port":443,"category":"china-russia-reality"},{"hostname":"www.philips.com","targetIp":null,"port":443,"category":"china-russia-reality"},{"hostname":"www.toyota.com","targetIp":null,"port":443,"category":"china-russia-reality"},{"hostname":"www.bmw.com","targetIp":null,"port":443,"category":"china-russia-reality"},{"hostname":"www.lg.com","targetIp":null,"port":443,"category":"china-russia-reality"},{"hostname":"www.supabase.com","targetIp":null,"port":443,"category":"china-russia-reality"},{"hostname":"linear.app","targetIp":null,"port":443,"category":"china-russia-reality"},{"hostname":"miro.com","targetIp":null,"port":443,"category":"china-russia-reality"},{"hostname":"www.deepl.com","targetIp":null,"port":443,"category":"china-russia-reality"},{"hostname":"www.behance.net","targetIp":null,"port":443,"category":"china-russia-reality"},{"hostname":"dribbble.com","targetIp":null,"port":443,"category":"china-russia-reality"},{"hostname":"www.docker.com","targetIp":null,"port":443,"category":"china-russia-reality"},{"hostname":"www.taylorfrancis.com","targetIp":null,"port":443,"category":"china-russia-reality"}]""")


def generate_dynamic_endpoints(target_count: int, include_ipv6: bool = False, masque_mode: bool = False):
    chosen = set()
    targets = []
    for item in SEED_ENDPOINTS:
        ip = str(item.get("ip", "")).strip()
        port = int(item.get("port", 443 if masque_mode else 2408))
        src = item.get("source", "masque" if masque_mode else "warp")
        if not ip:
            continue
        key = f"[{ip}]:{port}" if ":" in ip else f"{ip}:{port}"
        if key not in chosen:
            chosen.add(key)
            targets.append({"ip": ip, "port": port, "source": src})

    v4_pool = MASQUE_CIDRS_V4 if masque_mode else ALL_WARP_CIDRS_V4
    v6_pool = MASQUE_CIDRS_V6 if masque_mode else ALL_WARP_CIDRS_V6
    port_pool = MASQUE_PORTS if masque_mode else CANONICAL_WG_WARP_PORTS
    src_label = "masque" if masque_mode else "warp"

    cidrs = list(v4_pool) + (list(v6_pool) if include_ipv6 else [])
    attempts = 0
    max_attempts = max(target_count * 12, 1000)
    while len(targets) < target_count and attempts < max_attempts:
        attempts += 1
        cidr = random.choice(cidrs)
        port = random.choice(port_pool)
        if ":" in cidr:
            base = cidr.split("::/")[0]
            ip = f"{base}::{random.randint(1, 65534):x}:{random.randint(1, 65534):x}:{random.randint(1, 65534):x}:{random.randint(1, 65534):x}"
        else:
            prefix = cidr.split(".0/24")[0]
            ip = f"{prefix}.{random.randint(1, 254)}"
        key = f"[{ip}]:{port}" if ":" in ip else f"{ip}:{port}"
        if key not in chosen:
            chosen.add(key)
            targets.append({"ip": ip, "port": port, "source": src_label})

    return targets


# ============================================================================
# Pure-Python RFC 7748 X25519 (Curve25519)
# ============================================================================
_P25519 = (1 << 255) - 19
_A24 = 121665


def _cswap(swap: int, x2: int, x3: int):
    dummy = (-swap) & (x2 ^ x3)
    return x2 ^ dummy, x3 ^ dummy


def x25519_scalarmult(scalar_bytes: bytes, u_bytes: bytes) -> bytes:
    s = bytearray(scalar_bytes)
    s[0] &= 248
    s[31] &= 127
    s[31] |= 64
    k = int.from_bytes(s, "little")

    u_arr = bytearray(u_bytes)
    u_arr[31] &= 127
    u = int.from_bytes(u_arr, "little") % _P25519

    x1 = u
    x2, z2 = 1, 0
    x3, z3 = u, 1
    swap = 0

    for t in range(254, -1, -1):
        kt = (k >> t) & 1
        swap ^= kt
        x2, x3 = _cswap(swap, x2, x3)
        z2, z3 = _cswap(swap, z2, z3)
        swap = kt

        a = (x2 + z2) % _P25519
        aa = (a * a) % _P25519
        b = (x2 - z2) % _P25519
        bb = (b * b) % _P25519
        e = (aa - bb) % _P25519
        c = (x3 + z3) % _P25519
        d = (x3 - z3) % _P25519
        da = (d * a) % _P25519
        cb = (c * b) % _P25519
        x3 = pow((da + cb) % _P25519, 2, _P25519)
        z3 = (x1 * pow((da - cb) % _P25519, 2, _P25519)) % _P25519
        x2 = (aa * bb) % _P25519
        z2 = (e * (aa + _A24 * e)) % _P25519

    x2, x3 = _cswap(swap, x2, x3)
    z2, z3 = _cswap(swap, z2, z3)
    res = (x2 * pow(z2, _P25519 - 2, _P25519)) % _P25519
    return res.to_bytes(32, "little")


def x25519_public_key(priv_bytes: bytes) -> bytes:
    basepoint = bytes([9]) + bytes(31)
    return x25519_scalarmult(priv_bytes, basepoint)


def generate_wg_keypair():
    priv = bytearray(os.urandom(32))
    priv[0] &= 248
    priv[31] &= 127
    priv[31] |= 64
    priv_b = bytes(priv)
    pub_b = x25519_public_key(priv_b)
    return base64.b64encode(priv_b).decode(), base64.b64encode(pub_b).decode()


# ============================================================================
# Pure-Python RFC 8439 ChaCha20-Poly1305
# ============================================================================
def _rotl32(v: int, c: int) -> int:
    return ((v << c) & 0xFFFFFFFF) | (v >> (32 - c))


def _qround(st, a, b, c, d):
    st[a] = (st[a] + st[b]) & 0xFFFFFFFF; st[d] = _rotl32(st[d] ^ st[a], 16)
    st[c] = (st[c] + st[d]) & 0xFFFFFFFF; st[b] = _rotl32(st[b] ^ st[c], 12)
    st[a] = (st[a] + st[b]) & 0xFFFFFFFF; st[d] = _rotl32(st[d] ^ st[a], 8)
    st[c] = (st[c] + st[d]) & 0xFFFFFFFF; st[b] = _rotl32(st[b] ^ st[c], 7)


def _chacha20_block(key: bytes, counter: int, nonce: bytes) -> bytes:
    constants = (0x61707865, 0x3320646E, 0x79622D32, 0x6B206574)
    key_words = struct.unpack("<8I", key)
    nonce_words = struct.unpack("<3I", nonce)
    state = list(constants) + list(key_words) + [counter & 0xFFFFFFFF] + list(nonce_words)
    working = state[:]
    for _ in range(10):
        _qround(working, 0, 4, 8, 12)
        _qround(working, 1, 5, 9, 13)
        _qround(working, 2, 6, 10, 14)
        _qround(working, 3, 7, 11, 15)
        _qround(working, 0, 5, 10, 15)
        _qround(working, 1, 6, 11, 12)
        _qround(working, 2, 7, 8, 13)
        _qround(working, 3, 4, 9, 14)
    out = [(working[i] + state[i]) & 0xFFFFFFFF for i in range(16)]
    return struct.pack("<16I", *out)


def _chacha20_xor(key: bytes, counter: int, nonce: bytes, data: bytes) -> bytes:
    out = bytearray(len(data))
    for i in range(0, len(data), 64):
        ks = _chacha20_block(key, counter + (i // 64), nonce)
        chunk = data[i : i + 64]
        for j, b in enumerate(chunk):
            out[i + j] = b ^ ks[j]
    return bytes(out)


def _poly1305_mac(msg: bytes, one_time_key: bytes) -> bytes:
    r = int.from_bytes(one_time_key[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    s = int.from_bytes(one_time_key[16:32], "little")
    p = (1 << 130) - 5
    acc = 0
    for i in range(0, len(msg), 16):
        block = msg[i : i + 16]
        n = int.from_bytes(block + b"\x01", "little")
        acc = ((acc + n) * r) % p
    return ((acc + s) & ((1 << 128) - 1)).to_bytes(16, "little")


def aead_chacha20_poly1305_encrypt(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes) -> bytes:
    otk = _chacha20_block(key, 0, nonce)[:32]
    ct = _chacha20_xor(key, 1, nonce, plaintext)
    pad_aad = (16 - (len(aad) % 16)) % 16
    pad_ct = (16 - (len(ct) % 16)) % 16
    mac_data = aad + (b"\x00" * pad_aad) + ct + (b"\x00" * pad_ct) + struct.pack("<QQ", len(aad), len(ct))
    tag = _poly1305_mac(mac_data, otk)
    return ct + tag


# ============================================================================
# WireGuard Noise_IKpsk2 Handshake Initiation (Type 1) & Verification (Type 2)
# ============================================================================
_WG_CONSTRUCTION = b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s"
_WG_IDENTIFIER = b"WireGuard v1 zx2c4 Jason@zx2c4.com"
_WG_LABEL_MAC1 = b"mac1----"


def _wg_hash(data: bytes) -> bytes:
    return hashlib.blake2s(data, digest_size=32).digest()


def _hmac_blake2s(key: bytes, msg: bytes) -> bytes:
    if len(key) > 64:
        key = _wg_hash(key)
    k = key.ljust(64, b"\x00")
    ipad = bytes(b ^ 0x36 for b in k)
    opad = bytes(b ^ 0x5C for b in k)
    return _wg_hash(opad + _wg_hash(ipad + msg))


def _kdf1(key: bytes, inp: bytes) -> bytes:
    tmp = _hmac_blake2s(key, inp)
    return _hmac_blake2s(tmp, b"\x01")


def _kdf2(key: bytes, inp: bytes):
    tmp = _hmac_blake2s(key, inp)
    t1 = _hmac_blake2s(tmp, b"\x01")
    t2 = _hmac_blake2s(tmp, t1 + b"\x02")
    return t1, t2


_TAI_LOCK = __import__("threading").Lock()
_LAST_TAI_NS = 0


def _next_tai64n() -> bytes:
    global _LAST_TAI_NS
    with _TAI_LOCK:
        now_ns = time.time_ns()
        if now_ns <= _LAST_TAI_NS:
            now_ns = _LAST_TAI_NS + 1000
        _LAST_TAI_NS = now_ns
    secs = (now_ns // 1_000_000_000) + 0x400000000000000A + 37
    nanos = now_ns % 1_000_000_000
    return struct.pack(">QI", secs, nanos)


def build_wg_handshake_initiation(priv_b64: str, server_pub_b64: str, h1: int = 1, s1: int = 0):
    priv_b = base64.b64decode(priv_b64)
    server_pub = base64.b64decode(server_pub_b64)
    client_pub = x25519_public_key(priv_b)

    eph_priv = bytearray(os.urandom(32))
    eph_priv[0] &= 248
    eph_priv[31] &= 127
    eph_priv[31] |= 64
    eph_priv = bytes(eph_priv)
    eph_pub = x25519_public_key(eph_priv)

    ck = _wg_hash(_WG_CONSTRUCTION)
    h = _wg_hash(ck + _WG_IDENTIFIER)
    h = _wg_hash(h + server_pub)

    ck = _kdf1(ck, eph_pub)
    h = _wg_hash(h + eph_pub)

    ss1 = x25519_scalarmult(eph_priv, server_pub)
    ck, k = _kdf2(ck, ss1)
    enc_static = aead_chacha20_poly1305_encrypt(k, bytes(12), client_pub, h)
    h = _wg_hash(h + enc_static)

    ss2 = x25519_scalarmult(priv_b, server_pub)
    ck, k = _kdf2(ck, ss2)
    tai64n = _next_tai64n()
    enc_ts = aead_chacha20_poly1305_encrypt(k, bytes(12), tai64n, h)

    sender_idx = struct.unpack("<I", os.urandom(4))[0]
    body = struct.pack("<II", h1 & 0xFFFFFFFF, sender_idx) + eph_pub + enc_static + enc_ts
    mac1_key = _wg_hash(_WG_LABEL_MAC1 + server_pub)
    mac1 = hashlib.blake2s(body, key=mac1_key, digest_size=16).digest()
    msg = body + mac1 + bytes(16)
    prefix = os.urandom(s1) if s1 > 0 else b""
    return prefix + msg, sender_idx


# ============================================================================
# Real Cloudflare WARP Account Registration (Local PC + Cache + Worker Fallback)
# ============================================================================
def _load_cached_warp_creds(cache_dir: str):
    if not cache_dir:
        return None
    cache_path = os.path.join(cache_dir, "vortex_warp_creds.json")
    try:
        if os.path.isfile(cache_path):
            with open(cache_path, "r", encoding="utf-8") as fh:
                data = json.load(fh)
            if data.get("privateKey") and data.get("publicKey") and data.get("address"):
                data.setdefault("reserved", [0, 0, 0])
                data.setdefault("h1", 1); data.setdefault("h2", 2)
                data.setdefault("h3", 3); data.setdefault("h4", 4)
                data.setdefault("s1", 0); data.setdefault("s2", 0)
                data["source"] = "warp-cached"
                return data
    except Exception:
        pass
    return None


def _save_cached_warp_creds(cache_dir: str, creds: dict):
    if not cache_dir or not creds:
        return
    try:
        cache_path = os.path.join(cache_dir, "vortex_warp_creds.json")
        with open(cache_path, "w", encoding="utf-8") as fh:
            json.dump(creds, fh, indent=2)
    except Exception:
        pass


def register_warp_account(cache_dir: str = ""):
    cached = _load_cached_warp_creds(cache_dir)
    if cached:
        return cached

    priv_b64, pub_b64 = generate_wg_keypair()
    payload = json.dumps({
        "key": pub_b64,
        "install_id": "",
        "fcm_token": "",
        "tos": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z"),
        "model": "PC",
        "type": "Android",
        "locale": "en_US",
    }).encode("utf-8")

    headers = {
        "Content-Type": "application/json; charset=UTF-8",
        "User-Agent": "okhttp/3.12.1",
        "CF-Client-Version": "a-6.11-2223",
    }

    for url in (
        "https://api.cloudflareclient.com/v0a2158/reg",
        "https://api.cloudflareclient.com/v0a2483/reg",
        "https://api.cloudflareclient.com/v0a3629/reg",
    ):
        try:
            req = urllib.request.Request(url, data=payload, headers=headers, method="POST")
            with urllib.request.urlopen(req, timeout=8) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                reg_id = data.get("id")
                token = data.get("token")
                if reg_id and token:
                    try:
                        patch_headers = dict(headers)
                        patch_headers["Authorization"] = f"Bearer {token}"
                        patch_req = urllib.request.Request(
                            f"{url}/{reg_id}",
                            data=b'{"warp_enabled": true}',
                            headers=patch_headers,
                            method="PATCH",
                        )
                        with urllib.request.urlopen(patch_req, timeout=6):
                            pass
                    except Exception:
                        pass
                cfg = data.get("config", {})
                addrs = cfg.get("interface", {}).get("addresses", {})
                peers = cfg.get("peers", [])
                if addrs.get("v4") and addrs.get("v6") and peers:
                    cid = cfg.get("client_id", "")
                    cbytes = base64.b64decode(cid) if cid else b""
                    reserved = [cbytes[0], cbytes[1], cbytes[2]] if len(cbytes) >= 3 else [0, 0, 0]
                    v4 = addrs["v4"]
                    v6 = addrs["v6"]
                    creds = {
                        "privateKey": priv_b64,
                        "publicKey": peers[0].get("public_key", WARP_PUBKEY_DEFAULT),
                        "address": f"{v4 if '/' in v4 else v4 + '/32'}, {v6 if '/' in v6 else v6 + '/128'}",
                        "reserved": reserved,
                        "h1": 1, "h2": 2, "h3": 3, "h4": 4, "s1": 0, "s2": 0,
                        "source": "warp-registered",
                    }
                    _save_cached_warp_creds(cache_dir, creds)
                    return creds
        except Exception:
            continue

    # Fallback: register publicKey via VorteX Worker proxy (privateKey NEVER leaves PC)
    try:
        proxy_body = json.dumps({"publicKey": pub_b64}).encode("utf-8")
        proxy_req = urllib.request.Request(
            "https://wg.dokoondata.cv/api/warp/register",
            data=proxy_body,
            headers={"Content-Type": "application/json", "User-Agent": "VorteX-PC-Probe/4.1"},
            method="POST",
        )
        with urllib.request.urlopen(proxy_req, timeout=10) as resp:
            pdata = json.loads(resp.read().decode("utf-8"))
            if pdata.get("ipv4") and pdata.get("peerPublicKey"):
                v4 = pdata["ipv4"]
                v6 = pdata.get("ipv6", "")
                addr_str = f"{v4}, {v6}".strip(", ")
                creds = {
                    "privateKey": priv_b64,
                    "publicKey": pdata.get("peerPublicKey", WARP_PUBKEY_DEFAULT),
                    "address": addr_str,
                    "reserved": pdata.get("reserved") or [0, 0, 0],
                    "h1": 1, "h2": 2, "h3": 3, "h4": 4, "s1": 0, "s2": 0,
                    "source": "warp-proxy-registered",
                }
                _save_cached_warp_creds(cache_dir, creds)
                return creds
    except Exception:
        pass

    return None


def load_existing_conf(path: str):
    cfg = {"h1": 1, "h2": 2, "h3": 3, "h4": 4, "s1": 0, "s2": 0, "address": "172.16.0.2/32", "source": "conf-file"}
    with open(path, "r", encoding="utf-8") as fh:
        for raw in fh:
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = [x.strip() for x in line.split("=", 1)]
            kl = k.lower()
            if kl == "privatekey": cfg["privateKey"] = v
            elif kl == "publickey": cfg["publicKey"] = v
            elif kl == "address": cfg["address"] = v
            elif kl in ("h1", "h2", "h3", "h4", "s1", "s2") and v.isdigit():
                cfg[kl] = int(v)
    return cfg if cfg.get("privateKey") and cfg.get("publicKey") else None


def build_tls_sni_cps_i1(sni: str) -> str:
    host = (sni or "speed.cloudflare.com").strip().lower()
    host_hex = host.encode("ascii", "ignore").hex()
    hl = len(host)
    sni_ext = f"0000{hl+5:04x}{hl+3:04x}00{hl:04x}{host_hex}"
    exts = sni_ext + "002b00050403040303" + "0010000e000c02683208687474702f312e31"
    ext_len = len(exts) // 2
    body_len = 2 + 32 + 1 + 8 + 2 + 2 + ext_len
    rec_len = 4 + body_len
    prefix = f"160301{rec_len:04x}01{body_len:06x}0303"
    suffix = f"0000061301130213030100{ext_len:04x}{exts}"
    return f"<b 0x{prefix}><r 32><b 0x{suffix}>"


def build_quic_cps_i2(sni: str) -> str:
    host = (sni or "speed.cloudflare.com").strip().lower()
    host_hex = host.encode("ascii", "ignore").hex()
    return f"<b 0xc30000000108><r 8><b 0x08><r 8><b 0x004050060040><t><b 0x0000{len(host):04x}{host_hex}><r 24>"


def build_dns_cps_i3(sni: str) -> str:
    host = (sni or "cloudflare.com").strip().lower()
    qname = ""
    for label in [p for p in host.split(".") if p]:
        trimmed = label[:63]
        qname += f"{len(trimmed):02x}" + trimmed.encode("ascii", "ignore").hex()
    qname += "00"
    return f"<r 2><b 0x01000001000000000000{qname}00010001>"


_CPS_TOKEN_RE = re.compile(r"<([brct])s*([^>]*)>", re.IGNORECASE)


def compile_cps_tag(tag: str) -> bytes:
    if not tag or not tag.strip():
        return b""
    chunks = []
    for match in _CPS_TOKEN_RE.finditer(tag):
        kind = match.group(1).lower()
        arg = match.group(2).strip()
        if kind == "b":
            hex_str = arg[2:] if arg.lower().startswith("0x") else arg
            hex_str = re.sub(r"[^0-9a-fA-F]", "", hex_str)
            if len(hex_str) % 2 == 1:
                hex_str = "0" + hex_str
            if hex_str:
                chunks.append(bytes.fromhex(hex_str))
        elif kind == "r":
            n = max(1, min(1024, int(arg))) if arg.isdigit() else 16
            chunks.append(os.urandom(n))
        elif kind == "c":
            chunks.append(struct.pack(">I", random.randint(1, 0xFFFFFFFF)))
        elif kind == "t":
            chunks.append(struct.pack(">I", int(time.time()) & 0xFFFFFFFF))
    return b"".join(chunks)[:1200]


def build_quic_probe_packet() -> bytes:
    pkt = bytearray(1200)
    pkt[0] = 0xC0
    pkt[1:5] = b"\x0a\x0a\x0a\x0a"
    pkt[5] = 8
    pkt[6:14] = os.urandom(8)
    pkt[14] = 8
    pkt[15:23] = os.urandom(8)
    return bytes(pkt)


# ============================================================================
# RFC 5389 STUN Opener (Port-Reuse NAT Hole Punch — PattN Compatible)
# ============================================================================
_STUN_ADDR_CACHE = {}


def resolve_stun_opener(server_str: str):
    raw = (server_str or "").strip()
    if not raw or raw.lower() in ("off", "none", "false", "0"):
        return None
    if raw in _STUN_ADDR_CACHE:
        return _STUN_ADDR_CACHE[raw]
    host = raw
    port = 3478
    if raw.startswith("[") and "]:" in raw:
        host, p_str = raw[1:].split("]:", 1)
        port = int(p_str) if p_str.isdigit() else 3478
    elif ":" in raw and raw.count(":") == 1:
        host, p_str = raw.rsplit(":", 1)
        port = int(p_str) if p_str.isdigit() else 3478
    try:
        ip = host if ":" in host else socket.gethostbyname(host)
        _STUN_ADDR_CACHE[raw] = (ip, port)
        return (ip, port)
    except OSError:
        return None


def _disable_windows_udp_connreset(sock: socket.socket):
    # Prevent Windows WSAECONNRESET (10054) from ICMP Port Unreachable aborting UDP recvfrom
    try:
        if hasattr(socket, "SIO_UDP_CONNRESET"):
            sock.ioctl(socket.SIO_UDP_CONNRESET, False)
    except Exception:
        pass


def _is_stun_packet(data: bytes) -> bool:
    return len(data) >= 20 and data[4:8] == b"\x21\x12\xa4\x42"


def _send_stun_opener_on_socket(sock: socket.socket, target_ip: str, stun_addr):
    if not stun_addr:
        return
    stun_ip, stun_port = stun_addr
    if (":" in target_ip) != (":" in stun_ip):
        return
    prev_timeout = sock.gettimeout()
    try:
        # RFC 5389 Binding Request (20 bytes) sent on SAME ephemeral local UDP port
        stun_pkt = struct.pack(">HHI", 0x0001, 0x0000, 0x2112A442) + os.urandom(12)
        sock.sendto(stun_pkt, (stun_ip, stun_port))
        # Drain STUN Binding Response so it NEVER pollutes WireGuard / QUIC recv()!
        sock.settimeout(0.14)
        try:
            sock.recvfrom(512)
        except OSError:
            pass
    except OSError:
        pass
    finally:
        try:
            sock.settimeout(prev_timeout)
        except OSError:
            pass


def wg_handshake_round(ip: str, port: int, timeout: float, creds: dict, version: str, decoys: dict, stun_addr=None):
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_DGRAM)
    _disable_windows_udp_connreset(sock)
    sock.settimeout(timeout)
    target = (ip, port)
    try:
        _send_stun_opener_on_socket(sock, ip, stun_addr)
        if version in ("awg-1.5", "awg-2.0") and decoys.get("i1"):
            sock.sendto(decoys["i1"], target)
        if version == "awg-2.0":
            if decoys.get("i2"):
                sock.sendto(decoys["i2"], target)
            if decoys.get("i3"):
                sock.sendto(decoys["i3"], target)
        if version in ("awg-1.0", "awg-1.5", "awg-2.0"):
            for _ in range(AWG_JC):
                sock.sendto(os.urandom(random.randint(AWG_JMIN, AWG_JMAX)), target)

        h1 = 1 if version == "wg-standard" else creds.get("h1", 1)
        h2 = 2 if version == "wg-standard" else creds.get("h2", 2)
        s1 = 0 if version == "wg-standard" else creds.get("s1", 0)
        s2 = 0 if version == "wg-standard" else creds.get("s2", 0)

        pkt, sender_idx = build_wg_handshake_initiation(
            creds["privateKey"], creds["publicKey"], h1, s1
        )
        start = time.perf_counter()
        deadline = start + timeout
        sock.sendto(pkt, target)

        while True:
            rem = deadline - time.perf_counter()
            if rem <= 0:
                return False, None, "HANDSHAKE_TIMEOUT"
            sock.settimeout(rem)
            try:
                reply, r_addr = sock.recvfrom(2048)
            except ConnectionResetError:
                continue
            # Ignore stray late STUN packets or replies from unrelated endpoints
            if _is_stun_packet(reply):
                continue
            if r_addr[0] != ip or r_addr[1] != port:
                continue
            elapsed = max(1, round((time.perf_counter() - start) * 1000))
            if len(reply) >= s2 + 92:
                r_type = struct.unpack_from("<I", reply, s2)[0]
                r_recv = struct.unpack_from("<I", reply, s2 + 8)[0]
                if r_type == h2 and r_recv == sender_idx:
                    return True, elapsed, None
            if len(reply) == 64:
                r_type, r_recv = struct.unpack_from("<II", reply, 0)
                if r_type == 3 and r_recv == sender_idx:
                    return True, elapsed, None
            return False, None, "UNEXPECTED_REPLY"
    except socket.timeout:
        return False, None, "HANDSHAKE_TIMEOUT"
    except OSError as exc:
        return False, None, str(exc.__class__.__name__)
    finally:
        sock.close()


def udp_quic_round(ip: str, port: int, timeout: float, stun_addr=None):
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_DGRAM)
    _disable_windows_udp_connreset(sock)
    sock.settimeout(timeout)
    target = (ip, port)
    try:
        _send_stun_opener_on_socket(sock, ip, stun_addr)
        start = time.perf_counter()
        deadline = start + timeout
        sock.sendto(build_quic_probe_packet(), target)

        while True:
            rem = deadline - time.perf_counter()
            if rem <= 0:
                return False, None, "TIMEOUT"
            sock.settimeout(rem)
            try:
                reply, r_addr = sock.recvfrom(2048)
            except ConnectionResetError:
                continue
            # Strictly reject STUN packets & unrelated sources so MASQUE H3 never reports false positives
            if _is_stun_packet(reply):
                continue
            if r_addr[0] != ip or r_addr[1] != port:
                continue
            if len(reply) >= 8:
                return True, max(1, round((time.perf_counter() - start) * 1000)), None
    except socket.timeout:
        return False, None, "TIMEOUT"
    except OSError as exc:
        return False, None, str(exc.__class__.__name__)
    finally:
        sock.close()


def masque_h2_round(ip: str, port: int, timeout: float, sni: str = DEFAULT_MASQUE_SNI):
    eff_port = port if port in MASQUE_TLS_PORTS else 443
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        ctx.set_alpn_protocols(["h2", "http/1.1"])
    except Exception:
        pass
    start = time.perf_counter()
    raw = None
    try:
        raw = socket.create_connection((ip, eff_port), timeout=timeout)
        with ctx.wrap_socket(raw, server_hostname=sni or DEFAULT_MASQUE_SNI) as tls_sock:
            elapsed = max(1, round((time.perf_counter() - start) * 1000))
            alpn = tls_sock.selected_alpn_protocol()
            return True, alpn == "h2", elapsed, None
    except socket.timeout:
        return False, False, None, "MASQUE_H2_TIMEOUT"
    except Exception as exc:
        return False, False, None, str(exc.__class__.__name__)
    finally:
        if raw:
            try:
                raw.close()
            except Exception:
                pass


def tcp_round(ip: str, port: int, timeout: float):
    start = time.perf_counter()
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return True, max(1, round((time.perf_counter() - start) * 1000)), None
    except Exception as exc:
        return False, None, str(exc.__class__.__name__)


def probe_endpoint(target: dict, creds, decoys: dict, versions: list, stun_addr=None, masque_sni: str = DEFAULT_MASQUE_SNI) -> dict:
    raw_ip = target["ip"]
    port = int(target.get("port", 2408))
    source = target.get("source", "warp")
    ep_id = f"[{raw_ip}]:{port}" if ":" in raw_ip else f"{raw_ip}:{port}"
    now = datetime.datetime.now(datetime.timezone.utc).isoformat()

    try:
        resolved_ip = raw_ip if ":" in raw_ip else socket.gethostbyname(raw_ip)
    except OSError as exc:
        return {
            "id": ep_id, "ip": raw_ip, "port": port, "source": source,
            "status": "blocked", "method": "none", "handshakeVerified": False,
            "avgLatencyMs": None, "minLatencyMs": None, "maxLatencyMs": None,
            "jitterMs": None, "lossPercent": 100, "rounds": ROUNDS, "succeededRounds": 0,
            "udpOpen": False, "tcpLatencyMs": None, "stunOpenerUsed": bool(stun_addr),
            "versionResults": [], "bestVersion": None, "error": str(exc), "testedAt": now,
        }

    version_results = []
    all_rtts = []
    udp_open = False
    hs_verified = False
    last_err = None

    for idx, ver in enumerate(versions):
        if idx > 0:
            time.sleep(0.025)
        v_rtts = []
        v_err = None
        v_hs = False
        v_method = "none"

        if ver == "masque-h3":
            h3_ports = [port] if port in MASQUE_TLS_PORTS else [443, port]
            for r in range(ROUNDS):
                hit = False
                for hp in h3_ports:
                    ok_q, rtt_q, err_q = udp_quic_round(resolved_ip, hp, min(TIMEOUT_SEC, 1.3), stun_addr)
                    if ok_q and rtt_q is not None:
                        v_hs = True
                        udp_open = True
                        v_method = "masque-h3-quic"
                        v_rtts.append(rtt_q)
                        all_rtts.append(rtt_q)
                        hit = True
                        break
                    v_err = err_q or v_err
                if r == 0 and not hit:
                    break
        elif ver == "masque-h2":
            for r in range(ROUNDS):
                ok_h2, is_h2, rtt_h2, err_h2 = masque_h2_round(resolved_ip, port, min(TIMEOUT_SEC, 1.6), masque_sni)
                if ok_h2 and rtt_h2 is not None:
                    v_hs = v_hs or is_h2
                    v_method = "masque-h2-tls"
                    v_rtts.append(rtt_h2)
                    all_rtts.append(rtt_h2)
                else:
                    v_err = err_h2 or v_err
                    if r == 0 and not v_rtts:
                        break
        else:
            # Always test WireGuard / AmneziaWG (wg-standard, awg-1.0, awg-1.5, awg-2.0)
            wg_port = 2408 if (source in ("warp", "masque") and port in MASQUE_TLS_PORTS) else port
            if creds:
                for r in range(ROUNDS):
                    ok, rtt, err = wg_handshake_round(resolved_ip, wg_port, TIMEOUT_SEC, creds, ver, decoys, stun_addr)
                    if ok and rtt is not None:
                        v_hs = True
                        udp_open = True
                        v_method = "wg-handshake"
                        v_rtts.append(rtt)
                        all_rtts.append(rtt)
                    else:
                        v_err = err
                        if r == 0 and not v_hs:
                            break
            else:
                # Offline/unregistered fallback: verify UDP reachability on target port / 443
                v_err = "NO_WARP_KEY"
                ok_q, rtt_q, err_q = udp_quic_round(resolved_ip, 443, min(TIMEOUT_SEC, 1.2), stun_addr)
                if ok_q and rtt_q is not None:
                    udp_open = True
                    v_method = "udp-quic-443"
                    v_rtts.append(rtt_q)
                    all_rtts.append(rtt_q)
                else:
                    v_err = err_q or v_err

        v_ok = len(v_rtts)
        v_loss = round(((ROUNDS - min(ROUNDS, v_ok)) / ROUNDS) * 100)
        v_avg = round(sum(v_rtts) / v_ok) if v_ok else None
        if v_hs:
            v_status = "degraded" if (v_loss > 0 or (v_avg or 0) > 650) else "handshake-ok"
            hs_verified = True
        elif v_ok > 0:
            v_status = "degraded" if (v_avg or 0) > 450 else "reachable"
        else:
            v_status = "timeout"

        version_results.append({
            "version": ver,
            "status": v_status,
            "ok": v_ok > 0,
            "method": v_method,
            "handshakeVerified": v_hs,
            "latencyMs": v_avg,
            "lossPercent": v_loss,
            "error": v_err if v_ok == 0 else None,
        })
        if v_err and v_ok == 0:
            last_err = v_err

    h2_entry = next((v for v in version_results if v["version"] == "masque-h2" and v["ok"]), None)
    if h2_entry and h2_entry["latencyMs"] is not None:
        tcp_latency = h2_entry["latencyMs"]
    else:
        tcp_ok, tcp_ms, _ = tcp_round(resolved_ip, 443, min(TIMEOUT_SEC, 1.4))
        tcp_latency = tcp_ms if tcp_ok else None

    passing = [v for v in version_results if v["ok"] and v["latencyMs"] is not None]
    best_version = None
    if passing:
        passing.sort(key=lambda v: (0 if v["handshakeVerified"] else 1, v["lossPercent"], v["latencyMs"]))
        best = passing[0]
        best_version = best["version"]
        method = best["method"]
        status = best["status"]
        avg_ms = best["latencyMs"]
        min_ms = min(all_rtts) if all_rtts else avg_ms
        max_ms = max(all_rtts) if all_rtts else avg_ms
        loss_pct = best["lossPercent"]
        succeeded = ROUNDS if loss_pct == 0 else max(1, round((100 - loss_pct) * ROUNDS / 100))
    elif tcp_latency is not None:
        method = "tcp-fallback"
        status = "tcp-only"
        avg_ms = min_ms = max_ms = tcp_latency
        loss_pct = 0
        succeeded = 1
    else:
        method = "none"
        status = "timeout"
        avg_ms = min_ms = max_ms = None
        loss_pct = 100
        succeeded = 0

    jitter_ms = (
        round(sum(abs(all_rtts[i] - all_rtts[i - 1]) for i in range(1, len(all_rtts))) / (len(all_rtts) - 1))
        if len(all_rtts) > 1 else (0 if succeeded > 0 else None)
    )

    return {
        "id": ep_id, "ip": raw_ip, "port": port, "source": source,
        "status": status, "method": method, "handshakeVerified": hs_verified,
        "avgLatencyMs": avg_ms, "minLatencyMs": min_ms, "maxLatencyMs": max_ms,
        "jitterMs": jitter_ms, "lossPercent": loss_pct, "rounds": ROUNDS,
        "succeededRounds": min(ROUNDS, succeeded), "udpOpen": udp_open,
        "tcpLatencyMs": tcp_latency, "stunOpenerUsed": bool(stun_addr),
        "versionResults": version_results, "bestVersion": best_version,
        "error": last_err if succeeded == 0 else None, "testedAt": now,
    }


def probe_sni(target: dict) -> dict:
    hostname = target["hostname"].strip().lower()
    port = int(target.get("port", 443))
    override_ip = target.get("targetIp")
    category = target.get("category", "custom")
    now = datetime.datetime.now(datetime.timezone.utc).isoformat()
    item_id = f"{hostname}:{port}" + (f"@{override_ip}" if override_ip else "")

    dns_start = time.perf_counter()
    try:
        resolved_ip = override_ip or socket.gethostbyname(hostname)
        dns_ms = 0 if override_ip else max(1, round((time.perf_counter() - dns_start) * 1000))
    except OSError as exc:
        return {
            "id": item_id, "hostname": hostname, "resolvedIp": None, "targetIpUsed": None,
            "port": port, "category": category, "status": "error", "dnsMs": None,
            "tcpMs": None, "tlsMs": None, "totalMs": None, "tlsVersion": None, "cipher": None,
            "alpn": None, "certCn": None, "certIssuer": None, "certAuthorized": False,
            "quicSupported": False, "errorCode": str(exc.__class__.__name__), "testedAt": now,
        }

    if resolved_ip in POISONED_IPS:
        return {
            "id": item_id, "hostname": hostname, "resolvedIp": resolved_ip,
            "targetIpUsed": resolved_ip, "port": port, "category": category,
            "status": "dns-poisoned", "dnsMs": dns_ms, "tcpMs": None, "tlsMs": None,
            "totalMs": None, "tlsVersion": None, "cipher": None, "alpn": None,
            "certCn": None, "certIssuer": None, "certAuthorized": False,
            "quicSupported": False, "errorCode": "DNS_POISONED", "testedAt": now,
        }

    quic_ok, _, _ = udp_quic_round(resolved_ip, port, min(TIMEOUT_SEC, 1.0))
    tcp_ms = tls_ms = tls_ver = cipher_name = alpn = err_code = None
    status = "clean"

    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        ctx.set_alpn_protocols(["h2", "http/1.1"])
    except Exception:
        pass

    try:
        t0 = time.perf_counter()
        raw_sock = socket.create_connection((resolved_ip, port), timeout=TIMEOUT_SEC)
        tcp_ms = max(1, round((time.perf_counter() - t0) * 1000))
        try:
            t1 = time.perf_counter()
            with ctx.wrap_socket(raw_sock, server_hostname=hostname) as tls_sock:
                tls_ms = max(1, round((time.perf_counter() - t1) * 1000))
                tls_ver = tls_sock.version()
                c = tls_sock.cipher()
                cipher_name = c[0] if c else None
                alpn = tls_sock.selected_alpn_protocol()
        finally:
            raw_sock.close()
        total = dns_ms + tcp_ms + (tls_ms or 0)
        status = "slow" if total > 1200 else "clean"
    except socket.timeout:
        status = "timeout"
        err_code = "TLS_TIMEOUT" if tcp_ms is not None else "TCP_TIMEOUT"
    except (ConnectionResetError, BrokenPipeError, ssl.SSLEOFError, ssl.SSLError) as exc:
        status = "dpi-reset"
        err_code = exc.__class__.__name__
    except OSError as exc:
        status = "error"
        err_code = exc.__class__.__name__

    total_ms = (dns_ms + tcp_ms + tls_ms) if (tcp_ms is not None and tls_ms is not None) else None
    return {
        "id": item_id, "hostname": hostname, "resolvedIp": resolved_ip,
        "targetIpUsed": resolved_ip, "port": port, "category": category,
        "status": status, "dnsMs": dns_ms, "tcpMs": tcp_ms, "tlsMs": tls_ms,
        "totalMs": total_ms, "tlsVersion": tls_ver, "cipher": cipher_name, "alpn": alpn,
        "certCn": None, "certIssuer": None, "certAuthorized": status in ("clean", "slow"),
        "quicSupported": quic_ok, "errorCode": err_code, "testedAt": now,
    }


def sanitize_endpoint_filename(endpoint: str) -> str:
    raw = endpoint.strip().replace("[", "").replace("]", "").replace(":", "_")
    cleaned = "".join(c if (c.isalnum() or c in ".-_") else "_" for c in raw)
    while "__" in cleaned:
        cleaned = cleaned.replace("__", "_")
    cleaned = cleaned.strip("_.-")
    return cleaned or "config"


def write_ready_configs(base_dir: str, creds: dict, best_endpoint: str, best_sni: str, stun_server: str = DEFAULT_STUN_SERVER):
    i1_tag = build_tls_sni_cps_i1(best_sni)
    i2_tag = build_quic_cps_i2(best_sni)
    i3_tag = build_dns_cps_i3(best_sni)

    ep_ip = best_endpoint.rsplit(":", 1)[0].strip("[]")
    ep_port = int(best_endpoint.rsplit(":", 1)[1]) if ":" in best_endpoint else 2408
    wg_port = 2408 if ep_port in MASQUE_TLS_PORTS else ep_port
    wg_ep = f"[{ep_ip}]:{wg_port}" if ":" in ep_ip else f"{ep_ip}:{wg_port}"
    safe_ep = sanitize_endpoint_filename(wg_ep)[:18].rstrip("_.-") or "cfg"

    is_warp = creds.get("s1", 0) == 0 and creds.get("s2", 0) == 0 and creds.get("h1", 1) == 1
    ws_iface = [
        "[Interface]",
        f"PrivateKey = {creds['privateKey']}",
        f"Address = {creds['address']}",
        "DNS = 1.1.1.1, 1.0.0.1",
        "MTU = 1280",
        f"Jc = {AWG_JC}",
        f"Jmin = {AWG_JMIN}",
        f"Jmax = {AWG_JMAX}",
    ]
    awg_iface = list(ws_iface) + [
        f"S1 = {creds.get('s1', 0)}",
        f"S2 = {creds.get('s2', 0)}",
        f"H1 = {creds.get('h1', 1)}",
        f"H2 = {creds.get('h2', 2)}",
        f"H3 = {creds.get('h3', 3)}",
        f"H4 = {creds.get('h4', 4)}",
    ]
    peer_block = [
        "",
        "[Peer]",
        f"PublicKey = {creds['publicKey']}",
        f"Endpoint = {wg_ep}",
        "AllowedIPs = 0.0.0.0/0, ::/0",
        "PersistentKeepalive = 25",
    ]

    ws_header = [f"# Generated by VorteX v5.1.0 (WireSock Secure Connect | {wg_ep})"]
    ws_path = os.path.join(base_dir, f"VorteX_WS_{safe_ep}.conf")
    with open(ws_path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(ws_header + (ws_iface if is_warp else awg_iface) + peer_block) + "\n")

    awg15_header = [f"# Generated by VorteX v5.1.0 (AmneziaWG 1.5 Ready | {wg_ep})"]
    awg15_path = os.path.join(base_dir, f"VorteX_AWG15_{safe_ep}.conf")
    with open(awg15_path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(awg15_header + awg_iface + [f"I1 = {i1_tag}"] + peer_block) + "\n")

    awg20_header = [f"# Generated by VorteX v5.1.0 (AmneziaWG 2.0 Ready | {wg_ep})"]
    awg20_path = os.path.join(base_dir, f"VorteX_AWG20_{safe_ep}.conf")
    awg20_extra = [f"I1 = {i1_tag}", f"I2 = {i2_tag}", f"I3 = {i3_tag}"]
    if not is_warp and (creds.get("s3", 0) or creds.get("s4", 0)):
        awg20_extra = [f"S3 = {creds.get('s3', 0)}", f"S4 = {creds.get('s4', 0)}"] + awg20_extra
    with open(awg20_path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(awg20_header + awg_iface + awg20_extra + peer_block) + "\n")

    # Strict official Xray-core JSON (importable in PattN Windows, v2rayN, PattNG, v2rayNG)
    pattn_path = os.path.join(base_dir, f"VorteX_PattN_Xray_{safe_ep}.json")
    addr_list = [a.strip() for a in creds["address"].split(",") if a.strip()] or ["172.16.0.2/32"]
    reserved_arr = creds.get("reserved") or [0, 0, 0]
    pattn_payload = {
        "remarks": f"VorteX_Xray_WARP_{ep_ip}",
        "log": {"loglevel": "warning"},
        "dns": {"servers": ["1.1.1.1", "1.0.0.1"]},
        "inbounds": [
            {
                "tag": "socks-in",
                "listen": "127.0.0.1",
                "port": 10808,
                "protocol": "socks",
                "settings": {"auth": "noauth", "udp": True},
                "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"]},
            },
            {
                "tag": "http-in",
                "listen": "127.0.0.1",
                "port": 10809,
                "protocol": "http",
                "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"]},
            },
        ],
        "outbounds": [
            {
                "tag": "proxy",
                "protocol": "wireguard",
                "settings": {
                    "secretKey": creds["privateKey"],
                    "address": addr_list,
                    "peers": [
                        {
                            "endpoint": wg_ep,
                            "publicKey": creds["publicKey"],
                            "allowedIPs": ["0.0.0.0/0", "::/0"],
                            "keepAlive": 25,
                        }
                    ],
                    "reserved": reserved_arr,
                    "mtu": 1280,
                    "noKernelTun": True,
                },
            },
            {"tag": "direct", "protocol": "freedom", "settings": {"domainStrategy": "UseIPv4"}},
            {"tag": "block", "protocol": "blackhole", "settings": {}},
        ],
        "routing": {
            "domainStrategy": "IPIfNonMatch",
            "rules": [
                {
                    "type": "field",
                    "ip": ["10.0.0.0/8", "127.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "::1/128"],
                    "outboundTag": "direct",
                },
                {"type": "field", "domain": ["domain:ir"], "outboundTag": "direct"},
            ],
        },
    }
    with open(pattn_path, "w", encoding="utf-8") as fh:
        json.dump(pattn_payload, fh, indent=2)

    addr_uri = ",".join(addr_list)
    reserved_str = ",".join(str(x) for x in reserved_arr)
    wg_uri = (
        f"wireguard://{urllib.parse.quote(creds['privateKey'], safe='')}@{wg_ep}"
        f"?address={urllib.parse.quote(addr_uri, safe='')}"
        f"&publickey={urllib.parse.quote(creds['publicKey'], safe='')}"
        f"&mtu=1280&reserved={urllib.parse.quote(reserved_str, safe='')}"
        f"#VorteX_WARP_{safe_ep}"
    )

    return ws_path, awg15_path, awg20_path, pattn_path, wg_uri


# ============================================================================
# Local Web UDP Bridge (--bridge) — Lets https://wg.dokoondata.cv run REAL raw
# UDP AmneziaWG + MASQUE H3/H2 + STUN Opener directly on your Iranian ISP!
# ============================================================================
def _probe_raw_handshake_packet(ip: str, port: int, timeout: float, pkt_bytes: bytes, sender_idx: int, expected_h2: int, expected_s2: int, awg: dict, stun_addr=None):
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_DGRAM)
    _disable_windows_udp_connreset(sock)
    sock.settimeout(timeout)
    target = (ip, port)
    try:
        _send_stun_opener_on_socket(sock, ip, stun_addr)
        for key in ("i1", "i2", "i3"):
            tag = str(awg.get(key) or "").strip()
            if tag:
                raw_cps = compile_cps_tag(tag)
                if raw_cps:
                    sock.sendto(raw_cps, target)
        jc = max(0, min(16, int(awg.get("jc", 0) or 0)))
        jmin = max(8, min(512, int(awg.get("jmin", 40) or 40)))
        jmax = max(jmin, min(512, int(awg.get("jmax", 70) or 70)))
        for _ in range(jc):
            sock.sendto(os.urandom(random.randint(jmin, jmax)), target)
        start = time.perf_counter()
        deadline = start + timeout
        sock.sendto(pkt_bytes, target)
        while True:
            rem = deadline - time.perf_counter()
            if rem <= 0:
                return False, None, "HANDSHAKE_TIMEOUT"
            sock.settimeout(rem)
            try:
                reply, r_addr = sock.recvfrom(2048)
            except ConnectionResetError:
                continue
            if _is_stun_packet(reply):
                continue
            if r_addr[0] != ip or r_addr[1] != port:
                continue
            elapsed = max(1, round((time.perf_counter() - start) * 1000))
            if len(reply) >= expected_s2 + 92:
                r_type = struct.unpack_from("<I", reply, expected_s2)[0]
                r_recv = struct.unpack_from("<I", reply, expected_s2 + 8)[0]
                if r_type == expected_h2 and r_recv == sender_idx:
                    return True, elapsed, None
            if len(reply) == 64:
                r_type, r_recv = struct.unpack_from("<II", reply, 0)
                if r_type == 3 and r_recv == sender_idx:
                    return True, elapsed, None
            return False, None, "UNEXPECTED_REPLY"
    except socket.timeout:
        return False, None, "HANDSHAKE_TIMEOUT"
    except OSError as exc:
        return False, None, str(exc.__class__.__name__)
    finally:
        sock.close()


def _bridge_probe_endpoint_target(target: dict, rounds: int, timeout_sec: float, stun_addr=None, masque_sni: str = DEFAULT_MASQUE_SNI) -> dict:
    raw_ip = str(target.get("ip", "")).strip()
    port = int(target.get("port", 2408))
    source = target.get("source", "warp")
    label = target.get("label")
    ep_id = f"[{raw_ip}]:{port}" if ":" in raw_ip else f"{raw_ip}:{port}"
    now = datetime.datetime.now(datetime.timezone.utc).isoformat()

    try:
        resolved_ip = raw_ip if ":" in raw_ip else socket.gethostbyname(raw_ip)
    except OSError as exc:
        return {
            "id": ep_id, "ip": raw_ip, "port": port, "source": source, "label": label,
            "status": "blocked", "method": "none", "handshakeVerified": False,
            "avgLatencyMs": None, "minLatencyMs": None, "maxLatencyMs": None,
            "jitterMs": None, "lossPercent": 100, "rounds": rounds, "succeededRounds": 0,
            "udpOpen": False, "tcpLatencyMs": None, "stunOpenerUsed": bool(stun_addr),
            "versionResults": [], "error": str(exc), "testedAt": now,
        }

    v_probes = target.get("versionProbes") or []
    version_results = []
    all_rtts = []
    any_hs = False
    any_udp = False
    last_err = None

    for idx, vp in enumerate(v_probes):
        if idx > 0:
            time.sleep(0.025)
        ver = vp.get("version", "awg-1.5")
        awg = vp.get("awg") or {}
        hs_list = vp.get("handshakes") or []
        v_rtts = []
        v_hs = False
        v_method = "none"
        v_err = None

        if ver == "masque-h3":
            h3_ports = [port] if port in MASQUE_TLS_PORTS else [443, port]
            for r in range(rounds):
                hit = False
                for hp in h3_ports:
                    ok_q, rtt_q, err_q = udp_quic_round(resolved_ip, hp, min(timeout_sec, 1.3), stun_addr)
                    if ok_q and rtt_q is not None:
                        v_hs = True
                        any_hs = True
                        any_udp = True
                        v_method = "masque-h3-quic"
                        v_rtts.append(rtt_q)
                        all_rtts.append(rtt_q)
                        hit = True
                        break
                    v_err = err_q or v_err
                if r == 0 and not hit:
                    break
        elif ver == "masque-h2":
            for r in range(rounds):
                ok_h2, is_h2, rtt_h2, err_h2 = masque_h2_round(resolved_ip, port, min(timeout_sec, 1.6), masque_sni)
                if ok_h2 and rtt_h2 is not None:
                    if is_h2:
                        v_hs = True
                        any_hs = True
                    v_method = "masque-h2-tls"
                    v_rtts.append(rtt_h2)
                    all_rtts.append(rtt_h2)
                else:
                    v_err = err_h2 or v_err
                    if r == 0 and not v_rtts:
                        break
        else:
            for r in range(min(rounds, len(hs_list))):
                hs = hs_list[r]
                try:
                    pkt_bytes = base64.b64decode(hs.get("packetBase64", ""))
                    s_idx = int(hs.get("senderIndex", 0))
                    exp_h2 = int(hs.get("expectedH2", 2))
                    exp_s2 = int(hs.get("expectedS2", 0))
                except Exception:
                    continue
                ok, rtt, err = _probe_raw_handshake_packet(
                    resolved_ip, port, timeout_sec, pkt_bytes, s_idx, exp_h2, exp_s2, awg, stun_addr
                )
                if ok and rtt is not None:
                    v_hs = True
                    any_hs = True
                    any_udp = True
                    v_method = "wg-handshake"
                    v_rtts.append(rtt)
                    all_rtts.append(rtt)
                else:
                    v_err = err
                    if r == 0 and not v_hs:
                        break

            if not v_hs:
                ok_q, rtt_q, err_q = udp_quic_round(resolved_ip, 443, min(timeout_sec, 1.2), stun_addr)
                if ok_q and rtt_q is not None:
                    any_udp = True
                    v_method = "udp-quic-443"
                    v_rtts.append(rtt_q)
                    all_rtts.append(rtt_q)
                else:
                    v_err = err_q or v_err

        v_ok_count = len(v_rtts)
        v_avg = round(sum(v_rtts) / v_ok_count) if v_ok_count else None
        v_loss = round(((rounds - min(rounds, v_ok_count)) / rounds) * 100)
        if v_hs:
            v_status = "degraded" if (v_loss > 0 or (v_avg or 0) > 650) else "handshake-ok"
        elif v_ok_count > 0:
            v_status = "degraded" if (v_avg or 0) > 400 else "reachable"
        else:
            v_status = "timeout"

        version_results.append({
            "version": ver,
            "status": v_status,
            "ok": v_ok_count > 0,
            "handshakeVerified": v_hs,
            "latencyMs": v_avg,
            "lossPercent": v_loss,
            "method": v_method,
            "error": v_err if v_ok_count == 0 else None,
        })
        if v_err and v_ok_count == 0:
            last_err = v_err

    h2_entry = next((v for v in version_results if v["version"] == "masque-h2" and v["ok"]), None)
    if h2_entry and h2_entry["latencyMs"] is not None:
        tcp_latency = h2_entry["latencyMs"]
    else:
        tcp_ok, tcp_ms, _ = tcp_round(resolved_ip, 443, min(timeout_sec, 1.3))
        tcp_latency = tcp_ms if tcp_ok else None

    passing = [v for v in version_results if v["ok"] and v["latencyMs"] is not None]
    best_version = None
    if passing:
        passing.sort(key=lambda v: (0 if v["handshakeVerified"] else 1, v["lossPercent"], v["latencyMs"]))
        best = passing[0]
        best_version = best["version"]
        method = best["method"]
        status = best["status"]
        avg_ms = best["latencyMs"]
        min_ms = min(all_rtts) if all_rtts else avg_ms
        max_ms = max(all_rtts) if all_rtts else avg_ms
        loss_pct = best["lossPercent"]
        succeeded = rounds if loss_pct == 0 else max(1, round((100 - loss_pct) * rounds / 100))
    elif tcp_latency is not None:
        method = "tcp-fallback"
        status = "tcp-only"
        avg_ms = min_ms = max_ms = tcp_latency
        loss_pct = 0
        succeeded = 1
    else:
        method = "none"
        status = "timeout"
        avg_ms = min_ms = max_ms = None
        loss_pct = 100
        succeeded = 0

    jitter_ms = (
        round(sum(abs(all_rtts[i] - all_rtts[i - 1]) for i in range(1, len(all_rtts))) / (len(all_rtts) - 1))
        if len(all_rtts) > 1 else (0 if succeeded > 0 else None)
    )

    return {
        "id": ep_id, "ip": raw_ip, "port": port, "source": source, "label": label,
        "status": status, "method": method, "handshakeVerified": any_hs,
        "avgLatencyMs": avg_ms, "minLatencyMs": min_ms, "maxLatencyMs": max_ms,
        "jitterMs": jitter_ms, "lossPercent": loss_pct, "rounds": rounds,
        "succeededRounds": succeeded, "udpOpen": any_udp, "tcpLatencyMs": tcp_latency,
        "stunOpenerUsed": bool(stun_addr),
        "versionResults": version_results, "bestVersion": best_version,
        "error": last_err if succeeded == 0 else None, "testedAt": now,
    }


def _bridge_register_warp_public_key(public_key: str):
    payload = json.dumps({
        "key": public_key,
        "install_id": "",
        "fcm_token": "",
        "tos": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z"),
        "model": "PC",
        "type": "Android",
        "locale": "en_US",
    }).encode("utf-8")
    headers = {
        "Content-Type": "application/json; charset=UTF-8",
        "User-Agent": "okhttp/3.12.1",
        "CF-Client-Version": "a-6.11-2223",
    }
    for url in (
        "https://api.cloudflareclient.com/v0a2158/reg",
        "https://api.cloudflareclient.com/v0a2483/reg",
    ):
        try:
            req = urllib.request.Request(url, data=payload, headers=headers, method="POST")
            with urllib.request.urlopen(req, timeout=8) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                reg_id = data.get("id")
                token = data.get("token")
                if reg_id and token:
                    try:
                        ph = dict(headers)
                        ph["Authorization"] = f"Bearer {token}"
                        preq = urllib.request.Request(f"{url}/{reg_id}", data=b'{"warp_enabled": true}', headers=ph, method="PATCH")
                        with urllib.request.urlopen(preq, timeout=6):
                            pass
                    except Exception:
                        pass
                cfg = data.get("config", {})
                addrs = cfg.get("interface", {}).get("addresses", {})
                peers = cfg.get("peers", [])
                if addrs.get("v4") and addrs.get("v6") and peers:
                    cid = cfg.get("client_id", "")
                    cbytes = base64.b64decode(cid) if cid else b""
                    reserved = [cbytes[0], cbytes[1], cbytes[2]] if len(cbytes) >= 3 else [0, 0, 0]
                    v4 = addrs["v4"]
                    v6 = addrs["v6"]
                    return {
                        "accountId": reg_id or "warp-local",
                        "ipv4": v4 if "/" in v4 else f"{v4}/32",
                        "ipv6": v6 if "/" in v6 else f"{v6}/128",
                        "peerPublicKey": peers[0].get("public_key", WARP_PUBKEY_DEFAULT),
                        "defaultEndpoint": peers[0].get("endpoint", {}).get("v4", "162.159.192.1:2408"),
                        "clientIdBase64": cid,
                        "reserved": reserved,
                    }
        except Exception:
            continue
    return None


def start_local_web_bridge(host: str = "127.0.0.1", port: int = 24080):
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    class BridgeHandler(BaseHTTPRequestHandler):
        def _send_cors(self):
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Content-Type")
            self.send_header("Access-Control-Allow-Private-Network", "true")
            self.send_header("Cache-Control", "no-store")

        def _send_json(self, code: int, obj: dict):
            raw = json.dumps(obj).encode("utf-8")
            self.send_response(code)
            self._send_cors()
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def log_message(self, fmt, *args):
            print(f"[VorteX Bridge] {self.command} {self.path}")

        def do_OPTIONS(self):
            self.send_response(204)
            self._send_cors()
            self.end_headers()

        def do_GET(self):
            if self.path.split("?")[0] == "/api/env":
                self._send_json(200, {
                    "isLocalhost": True,
                    "runtime": "node-express",
                    "host": f"{host}:{port}",
                    "platform": "VorteX Local UDP Bridge (Python Real ISP)",
                    "nodeVersion": "Python 3 UDP",
                    "localAddresses": [host],
                    "serverTime": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                })
                return
            self._send_json(404, {"error": "Not found"})

        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0") or 0)
            raw_body = self.rfile.read(min(length, 2_000_000))
            try:
                body = json.loads(raw_body.decode("utf-8")) if raw_body else {}
            except Exception:
                self._send_json(400, {"error": "Invalid JSON"})
                return

            path = self.path.split("?")[0]
            if path == "/api/warp/register":
                pub = str(body.get("publicKey", "")).strip()
                res = _bridge_register_warp_public_key(pub)
                if res:
                    self._send_json(200, res)
                else:
                    self._send_json(502, {"error": "Could not reach Cloudflare WARP registration API"})
                return

            if path == "/api/probe/endpoints":
                targets = body.get("targets") or []
                rounds = max(1, min(5, int(body.get("rounds", 2) or 2)))
                timeout_sec = max(0.5, min(6.0, float(body.get("timeoutMs", 2000) or 2000) / 1000.0))
                workers = max(1, min(16, int(body.get("concurrency", 8) or 8)))
                stun_cfg = body.get("stunOpener") or {}
                stun_addr = resolve_stun_opener(stun_cfg.get("server") or DEFAULT_STUN_SERVER) if stun_cfg.get("enabled") else None
                masque_sni = str(body.get("masqueSni") or DEFAULT_MASQUE_SNI).strip()
                with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
                    results = list(
                        pool.map(
                            lambda t: _bridge_probe_endpoint_target(t, rounds, timeout_sec, stun_addr, masque_sni),
                            targets,
                        )
                    )
                self._send_json(200, {"results": results})
                return

            if path == "/api/probe/sni":
                targets = body.get("targets") or []
                with concurrent.futures.ThreadPoolExecutor(max_workers=10) as pool:
                    results = list(pool.map(probe_sni, targets))
                self._send_json(200, {"results": results})
                return

            self._send_json(404, {"error": "API route not found"})

    server = ThreadingHTTPServer((host, port), BridgeHandler)
    print("=" * 78)
    print(f"  [VorteX v4.0.0] Local Real-UDP Web Bridge ACTIVE at http://{host}:{port}")
    print("  Keep this window open and open https://wg.dokoondata.cv in your browser!")
    print("  Supports: WG, AmneziaWG 1.0/1.5/2.0, MASQUE H3/H2 + PattN STUN Opener.")
    print("=" * 78)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nBridge stopped.")
        server.server_close()


def main():
    parser = argparse.ArgumentParser(description="VorteX | WG.DokoonData.cv v4.0.0 — AmneziaWG, MASQUE H3/H2 & PattN STUN Opener Scanner")
    parser.add_argument("--bridge", action="store_true", help="Start local Real-UDP Web Bridge on http://127.0.0.1:24080 for WG.DokoonData.cv")
    parser.add_argument("--port", type=int, default=24080, help="Port for --bridge mode (default: 24080)")
    parser.add_argument("--conf", help="Optional path to existing WARP or personal AmneziaWG .conf")
    parser.add_argument("--masque", action="store_true", help="Focus endpoint sampling on MASQUE H3/H2 IP pools & ports")
    parser.add_argument("--stun", default=DEFAULT_STUN_SERVER, help="STUN Opener server (host:port) for port-reuse hole punching, or 'off' to disable")
    parser.add_argument("--count", type=int, default=200, help="Number of endpoints to scan (default: 200, max: 2000)")
    parser.add_argument("--ipv6", action="store_true", help="Include IPv6 pools in addition to IPv4 pools")
    parser.add_argument("--full", action="store_true", help="Extreme scan mode: 600 IPv4+IPv6 endpoints + all SNIs")
    parser.add_argument("--workers", type=int, default=25, help="Concurrent worker threads (default: 25)")
    parser.add_argument("--top", type=int, default=5, help="Number of top working endpoints to export configs for (default: 5)")
    parser.add_argument("--sni", default=DEFAULT_MASQUE_SNI, help="SNI domain used for MASQUE H2 & AmneziaWG 1.5/2.0 CPS decoys")
    parser.add_argument("--versions", default=",".join(DEFAULT_VERSIONS), help="Comma-separated protocol versions to test")
    args = parser.parse_args()

    if args.bridge:
        start_local_web_bridge("127.0.0.1", args.port)
        return

    include_ipv6 = args.ipv6 or args.full
    target_count = 600 if args.full else max(20, min(2000, args.count))
    workers = max(5, min(60, args.workers))
    versions = [v.strip() for v in args.versions.split(",") if v.strip() in DEFAULT_VERSIONS] or list(DEFAULT_VERSIONS)
    endpoints_to_scan = generate_dynamic_endpoints(target_count, include_ipv6=include_ipv6, masque_mode=args.masque)
    stun_addr = resolve_stun_opener(args.stun)

    decoys = {
        "i1": compile_cps_tag(build_tls_sni_cps_i1(args.sni)),
        "i2": compile_cps_tag(build_quic_cps_i2(args.sni)),
        "i3": compile_cps_tag(build_dns_cps_i3(args.sni)),
    }

    print("=" * 82)
    print("  [VorteX] WG.DokoonData.cv v4.0.0 — AmneziaWG + MASQUE H3/H2 + PattN STUN Scanner")
    print(f"  Mode: {'MASQUE H3/H2' if args.masque else 'WARP + MASQUE'} | STUN Opener: {args.stun if stun_addr else 'OFF'}")
    print(f"  Protocol Matrix: {', '.join(versions)} | Jc={AWG_JC} ({AWG_JMIN}-{AWG_JMAX}B) | SNI={args.sni}")
    print("  Created by: VorteX (https://wg.dokoondata.cv)")
    print("=" * 82)

    base_dir = os.path.dirname(os.path.abspath(__file__))
    creds = None
    if args.conf:
        creds = load_existing_conf(args.conf)
        print("Loaded credentials from:", args.conf if creds else "FAILED")
    else:
        print("Registering/loading Cloudflare WARP keypair for live WireGuard + AmneziaWG + MASQUE testing...")
        creds = register_warp_account(base_dir)
        if creds:
            print(f"  [OK] WARP keypair ready ({creds.get('source', 'registered')})! Testing WG + AWG 1.0/1.5/2.0 + MASQUE H3/H2.")
        else:
            print("  [WARN] WARP registration unreachable right now (pass --conf your.conf for real WG handshakes).")

    print(f"\nProbing {len(endpoints_to_scan)} endpoints x {len(versions)} protocols (WG + AWG + MASQUE) and {len(SNI_TARGETS)} SNIs using {workers} threads...")

    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        ep_results = list(pool.map(lambda ep: probe_endpoint(ep, creds, decoys, versions, stun_addr, args.sni), endpoints_to_scan))
        sni_results = list(pool.map(probe_sni, SNI_TARGETS))

    ep_results.sort(
        key=lambda r: (
            0 if r.get("handshakeVerified") else (1 if r["udpOpen"] else 2),
            r["lossPercent"],
            r["avgLatencyMs"] or 99999,
        )
    )
    sni_results.sort(key=lambda r: (0 if r["status"] == "clean" else 1, r["totalMs"] or 99999))

    wg_vers = {"wg-standard", "awg-1.0", "awg-1.5", "awg-2.0"}
    wg_ok_count = sum(
        1 for r in ep_results
        if any(vr["version"] in wg_vers and vr["ok"] for vr in r.get("versionResults", []))
    )
    h3_ok_count = sum(
        1 for r in ep_results
        if any(vr["version"] == "masque-h3" and vr["ok"] for vr in r.get("versionResults", []))
    )
    h2_ok_count = sum(
        1 for r in ep_results
        if any(vr["version"] == "masque-h2" and vr["ok"] for vr in r.get("versionResults", []))
    )
    hs_count = sum(1 for r in ep_results if r.get("handshakeVerified"))
    udp_count = sum(1 for r in ep_results if r.get("udpOpen"))
    clean_sni_count = sum(1 for r in sni_results if r["status"] == "clean")

    print(f"\n--- Top Endpoints (WG/AWG OK: {wg_ok_count} | MASQUE H3: {h3_ok_count} | MASQUE H2: {h2_ok_count} | Total Verified: {hs_count}/{len(ep_results)}) ---")
    short_names = {"wg-standard": "WG", "awg-1.0": "1.0", "awg-1.5": "1.5", "awg-2.0": "2.0", "masque-h3": "H3", "masque-h2": "H2"}
    for r in ep_results[:15]:
        v_summary = " | ".join(
            f"{short_names.get(vr['version'], vr['version'])}:{str(vr['latencyMs']) + 'ms' if vr['ok'] and vr['latencyMs'] is not None else 'X'}"
            for vr in r.get("versionResults", [])
        ) or (f"{r['avgLatencyMs']}ms" if r["avgLatencyMs"] is not None else "--")
        best_tag = r.get("bestVersion") or r["status"]
        print(f"  {r['id']:<24} | Best: {best_tag:<11} | {v_summary}")

    print(f"\n--- Top Clean SNIs (Clean: {clean_sni_count} / {len(sni_results)}) ---")
    for r in sni_results[:15]:
        tot_str = f"{r['totalMs']}ms" if r["totalMs"] is not None else "--"
        print(f"  {r['hostname']:<34} | {r['status']:<12} | {str(r['tlsVersion'] or '--'):<7} | Total: {tot_str:<7} | QUIC: {'Open' if r['quicSupported'] else 'Closed'}")

    out_json = os.path.join(base_dir, "awg_probe_results.json")
    with open(out_json, "w", encoding="utf-8") as fh:
        json.dump(
            {
                "version": "4.0.0",
                "author": "VorteX",
                "source": "vortex-awg-probe-pc",
                "generatedAt": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                "testedVersions": versions,
                "stunOpener": args.stun if stun_addr else None,
                "endpoints": ep_results,
                "snis": sni_results,
            },
            fh,
            indent=2,
        )

    print("\nSaved JSON results:", out_json)

    clean_snis = [s for s in sni_results if s["status"] in ("clean", "slow")]
    best_sni = clean_snis[0]["hostname"] if clean_snis else args.sni

    if creds:
        top_n = max(1, min(15, args.top))
        working_eps = [r["id"] for r in ep_results if r.get("handshakeVerified") or r.get("udpOpen")]
        selected_eps = working_eps[:top_n] if working_eps else ([ep_results[0]["id"]] if ep_results else ["162.159.192.1:443"])

        pattng_links = []
        print(f"\n[READY TO CONNECT CONFIGS GENERATED — {len(selected_eps)} ENDPOINT(S) | SNI: {best_sni}]")
        for idx, ep in enumerate(selected_eps, 1):
            ws_path, awg15_path, awg20_path, pattn_path, wg_uri = write_ready_configs(base_dir, creds, ep, best_sni, args.stun)
            pattng_links.append(wg_uri)
            print(f"  #{idx} Endpoint: {ep}")
            print(f"     PattNG Mobile: {wg_uri}")
            print(f"     PattN Windows: {os.path.basename(pattn_path)}")
            print(f"     AmneziaWG 1.5: {os.path.basename(awg15_path)}")
            print(f"     AmneziaWG 2.0: {os.path.basename(awg20_path)}")
            print(f"     WireSock:      {os.path.basename(ws_path)}")
        links_path = os.path.join(base_dir, "VorteX_PattNG_Mobile_Links.txt")
        with open(links_path, "w", encoding="utf-8") as fh:
            fh.write("\n".join(pattng_links) + "\n")
        print(f"\nSaved 1-click PattNG/v2rayNG mobile links: {links_path}")
    else:
        print("\nImport awg_probe_results.json into VorteX (WG.DokoonData.cv) web UI to combine with a real WARP key.")


if __name__ == "__main__":
    main()
