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
from typing import Dict, Any, List, Optional
import requests

BASE_URL = "https://www.virustotal.com/api/v3"

def epoch_to_iso(ts: Optional[int]) -> str:
    if not ts:
        return "-"
    try:
        return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S %Z")
    except Exception:
        return str(ts)

def is_valid_ip(value: str) -> bool:
    """Vérifie si la chaîne est une IP valide (v4 ou v6)"""
    try:
        ipaddress.ip_address(value.strip())
        return True
    except ValueError:
        return False

def parse_ioc_file(filepath: str) -> List[str]:
    """Lit le fichier IOC, ne garde que les lignes valides (IPs)"""
    indicators = []
    with open(filepath, "r", encoding="utf-8") as f:
        for line_num, line in enumerate(f, 1):
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            if not is_valid_ip(stripped):
                print(f"[AVERTISSEMENT] Ligne {line_num} ignorée : '{stripped}' n'est pas une IP valide.", file=sys.stderr)
                continue
            indicators.append(stripped)
    return indicators

def build_simple_ip_report(indicator: str, attributes: Dict[str, Any]) -> str:
    """Construit un rapport minimal avec seulement les infos demandées."""
    stats = attributes.get("last_analysis_stats", {}) or {}
    malicious = stats.get("malicious", 0)
    suspicious = stats.get("suspicious", 0)
    harmless = stats.get("harmless", 0)
    undetected = stats.get("undetected", 0)
    timeout = stats.get("timeout", 0)
    failure = stats.get("failure", 0)

    # Récupération des champs demandés
    asn = attributes.get("asn", "-")
    as_owner = attributes.get("as_owner", "-")
    country = attributes.get("country", "-")
    reputation = attributes.get("reputation", "-")
    last_analysis_date = epoch_to_iso(attributes.get("last_analysis_date"))

    parts = [
        f"# Rapport VirusTotal - IP {indicator}",
        "",
        "## Informations Clés",
        f"- **Score malveillant** : {malicious}",
        f"- **AS Number** : {asn}",
        f"- **AS Name** : {as_owner}",
        f"- **Pays** : {country}",
        f"- **Dernière analyse** : {last_analysis_date}",
        f"- **Réputation** : {reputation}",
        "",
        "## Détails de Détection",
        f"- Malicious : {malicious}",
        f"- Suspicious : {suspicious}",
        f"- Harmless : {harmless}",
        f"- Undetected : {undetected}",
        f"- Timeout : {timeout}",
        f"- Failure : {failure}",
    ]

    return "\n".join(parts) + "\n"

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
        url = f"{BASE_URL}/{obj_type}/{obj_id}"
        return self._req("GET", url)

def main():
    parser = argparse.ArgumentParser(
        description="Génère un rapport minimal VirusTotal uniquement pour des IP (IPv4/IPv6), "
                    "avec seulement : score malveillant, AS name/number, pays, dernière analyse."
    )
    parser.add_argument("-f", "--ioc-file", default="ioc.txt", help="Fichier contenant une IP par ligne (par défaut: ioc.txt)")
    parser.add_argument("-k", "--api-key", help="Clé API VirusTotal (sinon utiliser l'env VT_API_KEY)")
    parser.add_argument("-o", "--output", default="ip_report.md", help="Fichier de sortie Markdown (par défaut: ip_report.md)")
    parser.add_argument("--sleep", type=float, default=0.0, help="Délai en secondes entre requêtes (ex: 16 pour API gratuite)")
    parser.add_argument("--timeout", type=int, default=30, help="Timeout des requêtes HTTP (s)")

    args = parser.parse_args()

    api_key = args.api_key or os.environ.get("VT_API_KEY")
    if not api_key:
        print("Erreur: spécifiez une clé API (-k) ou définissez VT_API_KEY dans l'environnement.", file=sys.stderr)
        sys.exit(1)

    # Lecture et validation des IP
    try:
        indicators = parse_ioc_file(args.ioc_file)
    except OSError as e:
        print(f"Erreur lors de la lecture de {args.ioc_file}: {e}", file=sys.stderr)
        sys.exit(1)

    if not indicators:
        print("Aucune IP valide trouvée dans le fichier ioc.txt.", file=sys.stderr)
        sys.exit(1)

    client = VTClient(api_key=api_key, sleep_seconds=args.sleep, timeout=args.timeout)

    reports: List[str] = []
    ok = 0
    failed = 0

    for ip in indicators:
        try:
            root = client.get_object("ip_addresses", ip)
            attributes = root.get("data", {}).get("attributes", {}) or {}
            report = build_simple_ip_report(ip, attributes)
            reports.append(report)
            reports.append("\n---\n")
            ok += 1
        except RuntimeError as e:
            print(f"[ERREUR] Échec pour {ip}: {e}", file=sys.stderr)
            failed += 1
            continue

    if not reports:
        print("Aucun rapport généré.", file=sys.stderr)
        sys.exit(2)

    try:
        with open(args.output, "w", encoding="utf-8") as f:
            f.write("\n".join(reports))
        print(f"Rapport généré : {args.output} (succès: {ok}, échecs: {failed})")
    except OSError as e:
        print(f"Erreur lors de l'écriture du fichier {args.output}: {e}", file=sys.stderr)
        sys.exit(4)

if __name__ == "__main__":
    main()