#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import argparse
import os
import re
import sys
import time
import json
import ipaddress
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional, Tuple
import requests

BASE_URL = "https://www.virustotal.com/api/v3"

def epoch_to_iso(ts: Optional[int]) -> str:
    if not ts:
        return "-"
    try:
        return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S %Z")
    except Exception:
        return str(ts)

def is_hex(s: str) -> bool:
    return bool(re.fullmatch(r"[a-fA-F0-9]+", s))

def guess_indicator_type(value: str) -> str:
    v = value.strip()
    # Try IP (v4 or v6)
    try:
        ipaddress.ip_address(v)
        return "ip"
    except ValueError:
        pass
    # Try file hash (MD5/SHA1/SHA256 by length + hex)
    lv = len(v)
    if lv in (32, 40, 64) and is_hex(v):
        return "file"
    # Fallback to domain (very loose check)
    # Disallow spaces and schemes, require at least one dot and allowed chars
    if " " not in v and "://" not in v and re.fullmatch(r"[A-Za-z0-9.-]+\.[A-Za-z0-9.-]{2,}", v):
        return "domain"
    # As a last resort, assume domain
    return "domain"

class VTClient:
    def __init__(self, api_key: str, sleep_seconds: float = 0.0, timeout: int = 30):
        self.api_key = api_key
        self.sleep_seconds = sleep_seconds
        self.timeout = timeout
        self.session = requests.Session()
        self.session.headers.update({"x-apikey": self.api_key})

    def _sleep(self):
        if self.sleep_seconds > 0:
            time.sleep(self.sleep_seconds)

    def _req(self, method: str, url: str, params: Dict[str, Any] = None) -> Dict[str, Any]:
        self._sleep()
        try:
            r = self.session.request(method, url, params=params, timeout=self.timeout)
        except requests.RequestException as e:
            raise RuntimeError(f"Erreur réseau: {e}")
        if r.status_code == 429:
            raise RuntimeError("Rate limit atteint (HTTP 429). Ajoutez --sleep, patientez, ou utilisez une clé API avec un quota plus élevé.")
        if r.status_code == 401:
            raise RuntimeError("Non autorisé (HTTP 401). Clé API manquante/incorrecte ou privilèges insuffisants.")
        if r.status_code == 403:
            raise RuntimeError("Accès interdit (HTTP 403). Cette ressource peut nécessiter un plan supérieur.")
        if not r.ok:
            try:
                details = r.json()
            except Exception:
                details = r.text
            raise RuntimeError(f"Erreur HTTP {r.status_code}: {details}")
        try:
            return r.json()
        except json.JSONDecodeError:
            raise RuntimeError("Réponse non JSON reçue de l’API.")

    def get_object(self, obj_type: str, obj_id: str) -> Dict[str, Any]:
        # obj_type in {"files", "ip_addresses", "domains"}
        url = f"{BASE_URL}/{obj_type}/{obj_id}"
        return self._req("GET", url)

    def get_behaviour_summary(self, file_hash: str) -> Optional[Dict[str, Any]]:
        url = f"{BASE_URL}/files/{file_hash}/behaviour_summary"
        try:
            return self._req("GET", url)
        except RuntimeError:
            return None

    def list_behaviours(self, file_hash: str, max_items: int = 20) -> List[Dict[str, Any]]:
        rel = f"{BASE_URL}/files/{file_hash}/behaviours"
        items = []
        params = {"limit": 20}
        while True:
            data = self._req("GET", rel, params=params)
            chunk = data.get("data", [])
            items.extend(chunk)
            if len(items) >= max_items:
                return items[:max_items]
            next_link = data.get("links", {}).get("next")
            if not next_link:
                break
            rel = next_link
            params = None
        return items

    def get_comments(self, obj_type: str, obj_id: str, max_items: int = 50) -> List[Dict[str, Any]]:
        url = f"{BASE_URL}/{obj_type}/{obj_id}/comments"
        items = []
        params = {"limit": 20}
        while True:
            data = self._req("GET", url, params=params)
            chunk = data.get("data", [])
            items.extend(chunk)
            if len(items) >= max_items:
                return items[:max_items]
            next_link = data.get("links", {}).get("next")
            if not next_link:
                break
            url = next_link
            params = None
        return items

    def get_votes(self, obj_type: str, obj_id: str, max_items: int = 100) -> List[Dict[str, Any]]:
        url = f"{BASE_URL}/{obj_type}/{obj_id}/votes"
        items = []
        params = {"limit": 40}
        while True:
            data = self._req("GET", url, params=params)
            chunk = data.get("data", [])
            items.extend(chunk)
            if len(items) >= max_items:
                return items[:max_items]
            next_link = data.get("links", {}).get("next")
            if not next_link:
                break
            url = next_link
            params = None
        return items

    def get_relationship(self, obj_type: str, obj_id: str, rel_name: str, max_items: int = 200) -> List[Dict[str, Any]]:
        url = f"{BASE_URL}/{obj_type}/{obj_id}/relationships/{rel_name}"
        items = []
        params = {"limit": 40}
        while True:
            data = self._req("GET", url, params=params)
            chunk = data.get("data", [])
            items.extend(chunk)
            if len(items) >= max_items:
                return items[:max_items]
            next_link = data.get("links", {}).get("next")
            if not next_link:
                break
            url = next_link
            params = None
        return items

def summarize_analysis(attributes: Dict[str, Any]) -> Tuple[str, int, Dict[str, Any]]:
    stats = attributes.get("last_analysis_stats", {}) or {}
    results = attributes.get("last_analysis_results", {}) or {}
    malicious = stats.get("malicious", 0)
    suspicious = stats.get("suspicious", 0)
    harmless = stats.get("harmless", 0)
    undetected = stats.get("undetected", 0)
    timeout = stats.get("timeout", 0)
    failure = stats.get("failure", 0)
    summary = f"Malicious: {malicious} | Suspicious: {suspicious} | Harmless: {harmless} | Undetected: {undetected} | Timeout: {timeout} | Failure: {failure}"
    mal_list = []
    for eng_name, detail in results.items():
        if detail and detail.get("category") in ("malicious", "suspicious"):
            res = detail.get("result")
            mal_list.append((eng_name, res))
    mal_list = mal_list[:10]
    return summary, len(mal_list), {"engines": mal_list, "stats": stats}

def format_file_details(attr: Dict[str, Any]) -> str:
    parts = []
    parts.append(f"- Nom(s): {', '.join(attr.get('names', [])[:10]) or '-'}")
    parts.append(f"- Type: {attr.get('type_tag') or attr.get('type_description') or '-'}")
    parts.append(f"- Taille: {attr.get('size', '-')}")
    parts.append(f"- MD5: {attr.get('md5', '-')}")
    parts.append(f"- SHA1: {attr.get('sha1', '-')}")
    parts.append(f"- SHA256: {attr.get('sha256', '-')}")
    parts.append(f"- SSDEEP: {attr.get('ssdeep', '-')}")
    parts.append(f"- TLSH: {attr.get('tlsh', '-')}")
    parts.append(f"- VHASH: {attr.get('vhash', '-')}")
    parts.append(f"- Magic: {attr.get('magic', '-')}")
    parts.append(f"- Première soumission: {epoch_to_iso(attr.get('first_submission_date'))}")
    parts.append(f"- Dernière soumission: {epoch_to_iso(attr.get('last_submission_date'))}")
    sigs = attr.get("signature_info") or {}
    if sigs:
        publisher = sigs.get("publisher") or sigs.get("signers")
        parts.append(f"- Signature: {publisher or json.dumps(sigs)}")
    pe = attr.get("pe_info") or {}
    if pe:
        imphash = pe.get("imphash")
        compile_ts = epoch_to_iso(pe.get("timestamp"))
        parts.append(f"- PE: imphash={imphash or '-'}, timestamp compilation={compile_ts}")
    return "\n".join(parts)

def format_ip_details(attr: Dict[str, Any]) -> str:
    parts = []
    parts.append(f"- ASN: {attr.get('asn', '-')}")
    parts.append(f"- Organisation: {attr.get('as_owner', '-')}")
    parts.append(f"- Pays: {attr.get('country', '-')}")
    parts.append(f"- Réputation: {attr.get('reputation', '-')}")
    parts.append(f"- Dernière analyse: {epoch_to_iso(attr.get('last_analysis_date'))}")
    parts.append(f"- Harmless/Malicious/Suspicious: {attr.get('last_analysis_stats', {})}")
    return "\n".join(parts)

def format_domain_details(attr: Dict[str, Any]) -> str:
    parts = []
    parts.append(f"- Catégories: {', '.join(attr.get('categories', {}).values()) or '-'}")
    parts.append(f"- Popularité (rank): {attr.get('popularity_ranks', '-')}")
    parts.append(f"- WHOIS: {attr.get('whois', '-')[:500]}{'...' if attr.get('whois') and len(attr.get('whois'))>500 else ''}")
    parts.append(f"- Création WHOIS: {attr.get('whois_date', '-')}")
    parts.append(f"- Suffixe TLD: {attr.get('tld', '-')}")
    parts.append(f"- Réputation: {attr.get('reputation', '-')}")
    parts.append(f"- Dernière analyse: {epoch_to_iso(attr.get('last_analysis_date'))}")
    parts.append(f"- Harmless/Malicious/Suspicious: {attr.get('last_analysis_stats', {})}")
    return "\n".join(parts)

def safe_get_attr(obj: Dict[str, Any]) -> Dict[str, Any]:
    if not obj:
        return {}
    if "attributes" in obj:
        return obj.get("attributes", {}) or {}
    return obj

def format_relations_section(title: str, items: List[Dict[str, Any]], key_fields: List[str]) -> str:
    if not items:
        return f"### {title}\n- Aucun résultat"
    lines = [f"### {title}"]
    for i, it in enumerate(items[:50], 1):
        attr = safe_get_attr(it)
        display = []
        for k in key_fields:
            if k in attr:
                display.append(f"{k}={attr.get(k)}")
        if not display and "id" in it:
            display.append(f"id={it['id']}")
        lines.append(f"- [{i}] " + ", ".join(display) if display else f"- [{i}] {json.dumps(attr)[:200]}")
    if len(items) > 50:
        lines.append(f"- ... ({len(items)-50} supplémentaires)")
    return "\n".join(lines)

def build_report_for_file(indicator: str, root: Dict[str, Any], client: VTClient, max_items: int) -> str:
    data = root.get("data", {})
    attributes = data.get("attributes", {}) or {}
    summary_line, _, mal_details = summarize_analysis(attributes)

    parts = []
    parts.append(f"# Rapport VirusTotal - Fichier {indicator}\n")
    parts.append("## Détection")
    parts.append(f"- Synthèse: {summary_line}")
    if mal_details["engines"]:
        parts.append("- Extraits (jusqu’à 10 moteurs) :")
        for eng, res in mal_details["engines"]:
            parts.append(f"  - {eng}: {res}")
    parts.append("\n## Détails")
    parts.append(format_file_details(attributes))

    parts.append("\n## Relations")
    rels_to_fetch = [
        ("contacted_ips", ["ip_address", "country"]),
        ("contacted_domains", ["domain"]),
        ("contacted_urls", ["url"]),
        ("submissions", ["date", "source_country"]),
        ("downloaded_files", ["md5", "sha256", "type_tag"]),
        ("dropped_files", ["md5", "sha256", "type_tag"]),
        ("execution_parents", ["md5", "sha256", "type_tag"]),
        ("bundled_files", ["md5", "sha256", "type_tag"]),
    ]
    for rel_name, fields in rels_to_fetch:
        try:
            items = client.get_relationship("files", indicator, rel_name, max_items=max_items)
        except RuntimeError:
            items = []
        parts.append(format_relations_section(rel_name, items, fields))

    parts.append("\n## Behavior (sandbox)")
    beh_sum = client.get_behaviour_summary(indicator)
    if beh_sum and beh_sum.get("data"):
        b = beh_sum["data"]
        counts = []
        for k in ["processes", "modules", "mutants", "registry_keys", "files", "services", "dns_lookups", "contacted_ips", "contacted_domains"]:
            if k in b and isinstance(b[k], list):
                counts.append(f"{k}={len(b[k])}")
        if counts:
            parts.append("- Résumé: " + ", ".join(counts))
        if isinstance(b.get("dns_lookups"), list):
            dns_preview = [f"{d.get('hostname')}->{d.get('ip')}" for d in b["dns_lookups"][:10]]
            if dns_preview:
                parts.append("- DNS (extraits): " + ", ".join(dns_preview))
    else:
        parts.append("- Indisponible sur ce plan ou non observé.")

    try:
        runs = client.list_behaviours(indicator, max_items=10)
        if runs:
            parts.append("\n### Exécutions sandbox")
            for r in runs:
                attr = safe_get_attr(r)
                parts.append(f"- Sandbox: {attr.get('sandbox_name', '-')}, "
                             f"date: {epoch_to_iso(attr.get('date'))}, "
                             f"threat_level: {attr.get('threat_level', '-')}, "
                             f"verdict: {attr.get('verdict', '-')}")
    except RuntimeError:
        pass

    parts.append("\n## Communauté")
    rep = attributes.get("reputation")
    if rep is not None:
        parts.append(f"- Réputation agrégée: {rep}")
    try:
        comments = client.get_comments("files", indicator, max_items=20)
        if comments:
            parts.append("### Commentaires (extraits)")
            for c in comments:
                attr = safe_get_attr(c)
                author = (attr.get("author") or {}).get("id") if isinstance(attr.get("author"), dict) else "-"
                date = epoch_to_iso(attr.get("date"))
                text = attr.get("text", "").strip().replace("\r", "")
                preview = text[:300] + ("..." if len(text) > 300 else "")
                parts.append(f"- {date} par {author}: {preview}")
        votes = client.get_votes("files", indicator, max_items=50)
        if votes:
            mal = sum(1 for v in votes if safe_get_attr(v).get("verdict") == "malicious")
            har = sum(1 for v in votes if safe_get_attr(v).get("verdict") == "harmless")
            parts.append(f"- Votes: malicious={mal}, harmless={har}, total={len(votes)}")
    except RuntimeError:
        parts.append("- Impossible de récupérer les données communauté (limites API).")

    return "\n".join(parts) + "\n"

def build_report_for_ip(indicator: str, root: Dict[str, Any], client: VTClient, max_items: int) -> str:
    data = root.get("data", {})
    attributes = data.get("attributes", {}) or {}
    summary_line, _, _ = summarize_analysis(attributes)

    parts = []
    parts.append(f"# Rapport VirusTotal - IP {indicator}\n")
    parts.append("## Détection")
    parts.append(f"- Synthèse: {summary_line}")

    parts.append("\n## Détails")
    parts.append(format_ip_details(attributes))

    parts.append("\n## Relations")
    rels_to_fetch = [
        ("resolutions", ["host_name", "ip_address"]),
        ("communicating_files", ["md5", "sha256", "type_tag"]),
        ("downloaded_files", ["md5", "sha256", "type_tag"]),
        ("referrer_files", ["md5", "sha256", "type_tag"]),
        ("urls", ["url"]),
    ]
    for rel_name, fields in rels_to_fetch:
        try:
            items = client.get_relationship("ip_addresses", indicator, rel_name, max_items=max_items)
        except RuntimeError:
            items = []
        parts.append(format_relations_section(rel_name, items, fields))

    parts.append("\n## Communauté")
    rep = attributes.get("reputation")
    if rep is not None:
        parts.append(f"- Réputation agrégée: {rep}")
    try:
        comments = client.get_comments("ip_addresses", indicator, max_items=20)
        if comments:
            parts.append("### Commentaires (extraits)")
            for c in comments:
                attr = safe_get_attr(c)
                author = (attr.get("author") or {}).get("id") if isinstance(attr.get("author"), dict) else "-"
                date = epoch_to_iso(attr.get("date"))
                text = attr.get("text", "").strip().replace("\r", "")
                preview = text[:300] + ("..." if len(text) > 300 else "")
                parts.append(f"- {date} par {author}: {preview}")
        votes = client.get_votes("ip_addresses", indicator, max_items=50)
        if votes:
            mal = sum(1 for v in votes if safe_get_attr(v).get("verdict") == "malicious")
            har = sum(1 for v in votes if safe_get_attr(v).get("verdict") == "harmless")
            parts.append(f"- Votes: malicious={mal}, harmless={har}, total={len(votes)}")
    except RuntimeError:
        parts.append("- Impossible de récupérer les données communauté (limites API).")

    return "\n".join(parts) + "\n"

def build_report_for_domain(indicator: str, root: Dict[str, Any], client: VTClient, max_items: int) -> str:
    data = root.get("data", {})
    attributes = data.get("attributes", {}) or {}
    summary_line, _, _ = summarize_analysis(attributes)

    parts = []
    parts.append(f"# Rapport VirusTotal - Domaine {indicator}\n")
    parts.append("## Détection")
    parts.append(f"- Synthèse: {summary_line}")

    parts.append("\n## Détails")
    parts.append(format_domain_details(attributes))

    parts.append("\n## Relations")
    rels_to_fetch = [
        ("resolutions", ["host_name", "ip_address"]),
        ("subdomains", ["id"]),
        ("siblings", ["id"]),
        ("communicating_files", ["md5", "sha256", "type_tag"]),
        ("downloaded_files", ["md5", "sha256", "type_tag"]),
        ("referrer_files", ["md5", "sha256", "type_tag"]),
        ("urls", ["url"]),
    ]
    for rel_name, fields in rels_to_fetch:
        try:
            items = client.get_relationship("domains", indicator, rel_name, max_items=max_items)
        except RuntimeError:
            items = []
        parts.append(format_relations_section(rel_name, items, fields))

    parts.append("\n## Communauté")
    rep = attributes.get("reputation")
    if rep is not None:
        parts.append(f"- Réputation agrégée: {rep}")
    try:
        comments = client.get_comments("domains", indicator, max_items=20)
        if comments:
            parts.append("### Commentaires (extraits)")
            for c in comments:
                attr = safe_get_attr(c)
                author = (attr.get("author") or {}).get("id") if isinstance(attr.get("author"), dict) else "-"
                date = epoch_to_iso(attr.get("date"))
                text = attr.get("text", "").strip().replace("\r", "")
                preview = text[:300] + ("..." if len(text) > 300 else "")
                parts.append(f"- {date} par {author}: {preview}")
        votes = client.get_votes("domains", indicator, max_items=50)
        if votes:
            mal = sum(1 for v in votes if safe_get_attr(v).get("verdict") == "malicious")
            har = sum(1 for v in votes if safe_get_attr(v).get("verdict") == "harmless")
            parts.append(f"- Votes: malicious={mal}, harmless={har}, total={len(votes)}")
    except RuntimeError:
        parts.append("- Impossible de récupérer les données communauté (limites API).")

    return "\n".join(parts) + "\n"

def main():
    parser = argparse.ArgumentParser(description="Génère des rapports VirusTotal (fichier/IP/domaine) en Markdown depuis ioc.txt.")
    parser.add_argument("-f", "--ioc-file", default="ioc.txt", help="Fichier contenant un indicateur par ligne (par défaut: ioc.txt)")
    parser.add_argument("-k", "--api-key", help="Clé API VirusTotal (sinon utiliser l'env VT_API_KEY)")
    parser.add_argument("-o", "--output", default="report.md", help="Fichier de sortie Markdown agrégé (par défaut: report.md)")
    parser.add_argument("--max-items", type=int, default=200, help="Nombre max d’éléments par relation (par défaut 200)")
    parser.add_argument("--sleep", type=float, default=0.0, help="Délai en secondes entre requêtes (ex: 16 pour API gratuite)")
    parser.add_argument("--timeout", type=int, default=30, help="Timeout des requêtes HTTP (s)")
    args = parser.parse_args()

    api_key = args.api_key or os.environ.get("VT_API_KEY")
    if not api_key:
        print("Erreur: spécifiez une clé API (-k) ou définissez VT_API_KEY dans l'environnement.", file=sys.stderr)
        sys.exit(1)

    # Lire les indicateurs depuis ioc.txt
    try:
        with open(args.ioc_file, "r", encoding="utf-8") as f:
            indicators = [line.strip() for line in f if line.strip() and not line.strip().startswith("#")]
    except OSError as e:
        print(f"Erreur lors de la lecture de {args.ioc_file}: {e}", file=sys.stderr)
        sys.exit(1)

    if not indicators:
        print(f"Aucun indicateur valide trouvé dans {args.ioc_file}.", file=sys.stderr)
        sys.exit(1)

    collection_map = {
        "file": "files",
        "ip": "ip_addresses",
        "domain": "domains",
    }

    client = VTClient(api_key=api_key, sleep_seconds=args.sleep, timeout=args.timeout)

    reports: List[str] = []
    ok = 0
    failed = 0

    for indicator in indicators:
        ind_type_guess = guess_indicator_type(indicator)
        vt_type = collection_map.get(ind_type_guess, "domains")

        try:
            root = client.get_object(vt_type, indicator)
        except RuntimeError as e:
            print(f"[ERREUR] Échec de la récupération de l'objet {indicator}: {e}", file=sys.stderr)
            failed += 1
            continue

        try:
            if ind_type_guess == "file":
                report = build_report_for_file(indicator, root, client, args.max_items)
            elif ind_type_guess == "ip":
                report = build_report_for_ip(indicator, root, client, args.max_items)
            else:
                report = build_report_for_domain(indicator, root, client, args.max_items)
        except Exception as e:
            print(f"[ERREUR] Construction du rapport pour {indicator}: {e}", file=sys.stderr)
            failed += 1
            continue

        # Séparateur entre rapports pour le fichier agrégé
        reports.append(report)
        reports.append("\n---\n")
        ok += 1

    if not reports:
        print("Aucun rapport généré.", file=sys.stderr)
        sys.exit(2)

    try:
        with open(args.output, "w", encoding="utf-8") as f:
            f.write("\n".join(reports))
        print(f"Rapport agrégé généré: {args.output} (succès: {ok}, échecs: {failed})")
    except OSError as e:
        print(f"Erreur lors de l'écriture du fichier {args.output}: {e}", file=sys.stderr)
        sys.exit(4)

if __name__ == "__main__":
    main()