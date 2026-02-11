#!/usr/bin/env python3
"""
TEPES CLI - Command-line threat hunting interface.

Usage:
    python threat_hunt.py hunt T1486
    python threat_hunt.py hunt --query "ransomware encrypting files"
    python threat_hunt.py search "lateral movement"
    python threat_hunt.py sigma --technique T1059
    python threat_hunt.py ingest
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
import time
from pathlib import Path

# Add project root to path
sys.path.insert(0, str(Path(__file__).parent))

from src.core.config import get_settings
from src.core.logging_config import setup_logging, get_logger
from src.services.mitre_attack import get_mitre_service
from src.services.sigma_rules import get_sigma_service
from src.services.hunting_engine import get_hunting_engine
from src.services.threat_intel import get_threat_intel_service
from src.services.playbook_manager import get_playbook_manager

logger = get_logger(__name__)

# ── ANSI Colors ──────────────────────────────────────────────
RED = "\033[91m"
GREEN = "\033[92m"
YELLOW = "\033[93m"
BLUE = "\033[94m"
CYAN = "\033[96m"
BOLD = "\033[1m"
DIM = "\033[2m"
RESET = "\033[0m"


def banner():
    print(f"""{RED}
╔╦╗╔═╗╔═╗╔═╗╔═╗
 ║ ║╣ ╠═╝║╣ ╚═╗
 ╩ ╚═╝╩  ╚═╝╚═╝{RESET}
{DIM}Threat Hunter AI Platform v1.0{RESET}
{DIM}MITRE ATT&CK + Sigma + ES + LLM{RESET}
""")


def load_services():
    """Initialize and load all data services."""
    print(f"{DIM}Loading knowledge bases...{RESET}")

    mitre = get_mitre_service()
    try:
        count = mitre.load_data()
        print(f"  {GREEN}✓{RESET} MITRE ATT&CK: {count} techniques")
    except Exception as e:
        print(f"  {YELLOW}⚠{RESET} MITRE ATT&CK: {e}")

    sigma = get_sigma_service()
    try:
        count = sigma.load_rules()
        print(f"  {GREEN}✓{RESET} Sigma rules: {count} rules")
    except Exception as e:
        print(f"  {YELLOW}⚠{RESET} Sigma rules: {e}")

    ti = get_threat_intel_service()
    try:
        count = ti.load_feeds()
        print(f"  {GREEN}✓{RESET} Threat intel: {count} IOCs")
    except Exception as e:
        print(f"  {YELLOW}⚠{RESET} Threat intel: {e}")

    pm = get_playbook_manager()
    try:
        count = pm.load_playbooks()
        print(f"  {GREEN}✓{RESET} Playbooks: {count} playbooks")
    except Exception as e:
        print(f"  {YELLOW}⚠{RESET} Playbooks: {e}")

    print()


async def cmd_hunt(args):
    """Generate a hunting plan."""
    load_services()
    engine = get_hunting_engine()

    start = time.time()

    if args.technique:
        print(f"{BOLD}Hunting: {CYAN}{args.technique}{RESET}")
        print(f"{DIM}{'─' * 60}{RESET}\n")
        plan = await engine.hunt_by_technique(
            args.technique,
            use_llm=not args.no_llm,
            time_range=args.time_range,
        )
    elif args.query:
        print(f"{BOLD}Hunting: {CYAN}{args.query}{RESET}")
        print(f"{DIM}{'─' * 60}{RESET}\n")
        plan = await engine.hunt_by_query(
            args.query,
            use_llm=not args.no_llm,
        )
    else:
        print(f"{RED}Error: Provide --technique or --query{RESET}")
        sys.exit(1)

    elapsed = time.time() - start

    # Print the report
    report = plan.to_report()
    print(report)

    # Summary footer
    print(f"\n{DIM}{'─' * 60}{RESET}")
    print(f"{GREEN}✓ Hunting plan generated in {elapsed:.1f}s{RESET}")
    print(f"  Sigma rules matched: {BOLD}{len(plan.sigma_rules)}{RESET}")
    print(f"  ES queries ready:    {BOLD}{len(plan.es_queries)}{RESET}")
    print(f"  IOCs correlated:     {BOLD}{len(plan.related_iocs)}{RESET}")
    print(f"  Playbooks mapped:    {BOLD}{len(plan.related_playbooks)}{RESET}")

    # Export if requested
    if args.output:
        output_path = Path(args.output)
        if args.format == "json":
            output_path.write_text(json.dumps(plan.model_dump(), indent=2, default=str))
        else:
            output_path.write_text(report)
        print(f"\n{GREEN}Exported to: {output_path}{RESET}")


async def cmd_search(args):
    """Search MITRE ATT&CK techniques."""
    load_services()
    mitre = get_mitre_service()

    print(f"{BOLD}Searching: {CYAN}{args.query}{RESET}\n")

    results = mitre.search_techniques(args.query, n_results=args.limit)

    if not results:
        print(f"{YELLOW}No techniques found.{RESET}")
        return

    for i, r in enumerate(results, 1):
        t = r.technique
        score = r.relevance_score
        color = GREEN if score > 0.7 else YELLOW if score > 0.4 else DIM
        print(
            f"  {color}{i:2d}. [{t.technique_id}] {t.name}{RESET} "
            f"{DIM}(score: {score:.3f}){RESET}"
        )
        print(f"      Tactics: {', '.join(t.tactics)}")
        if t.platforms:
            print(f"      Platforms: {', '.join(t.platforms)}")
        print()


async def cmd_sigma(args):
    """List Sigma rules for a technique."""
    load_services()
    sigma = get_sigma_service()

    if args.technique:
        rules = sigma.get_rules_by_technique(args.technique)
        print(f"{BOLD}Sigma rules for {CYAN}{args.technique}{RESET}: {len(rules)} found\n")
    elif args.search:
        rules = sigma.search_rules(args.search, n_results=args.limit)
        print(f"{BOLD}Sigma search: {CYAN}{args.search}{RESET}: {len(rules)} found\n")
    else:
        stats = sigma.get_stats()
        print(f"{BOLD}Sigma Rule Statistics{RESET}")
        print(f"  Total rules: {stats.total_rules}")
        print(f"  By level: {json.dumps(stats.by_level, indent=4)}")
        return

    for i, rule in enumerate(rules, 1):
        level_color = {
            "critical": RED,
            "high": YELLOW,
            "medium": CYAN,
            "low": DIM,
        }.get(rule.level, RESET)

        print(f"  {i}. {BOLD}{rule.title}{RESET}")
        print(f"     Level: {level_color}{rule.level}{RESET}")
        if rule.description:
            desc = rule.description[:120] + "..." if len(rule.description) > 120 else rule.description
            print(f"     {DIM}{desc}{RESET}")
        print()


async def cmd_ingest(args):
    """Run data ingestion pipeline."""
    print(f"{BOLD}Running TEPES data ingestion...{RESET}\n")

    # Download MITRE ATT&CK
    print(f"{CYAN}[1/4] MITRE ATT&CK{RESET}")
    try:
        from src.ingestion.download_mitre import download_mitre_data
        count = await download_mitre_data()
        print(f"  {GREEN}✓{RESET} Downloaded {count} techniques\n")
    except Exception as e:
        print(f"  {YELLOW}⚠{RESET} {e}\n")

    # Download Sigma rules
    print(f"{CYAN}[2/4] Sigma Rules{RESET}")
    try:
        from src.ingestion.download_sigma import download_sigma_rules
        count = await download_sigma_rules()
        print(f"  {GREEN}✓{RESET} Downloaded {count} rules\n")
    except Exception as e:
        print(f"  {YELLOW}⚠{RESET} {e}\n")

    # Ingest into vector store
    print(f"{CYAN}[3/4] Vector Store Ingestion{RESET}")
    try:
        from src.ingestion.ingest_all import ingest_all
        counts = await ingest_all()
        for source, count in counts.items():
            print(f"  {GREEN}✓{RESET} {source}: {count} documents")
        print()
    except Exception as e:
        print(f"  {YELLOW}⚠{RESET} {e}\n")

    # Verify
    print(f"{CYAN}[4/4] Verification{RESET}")
    load_services()
    print(f"\n{GREEN}✓ Ingestion complete!{RESET}")


def main():
    banner()
    setup_logging()

    parser = argparse.ArgumentParser(
        description="TEPES - Threat Hunter AI CLI",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    subparsers = parser.add_subparsers(dest="command", help="Available commands")

    # hunt command
    hunt_parser = subparsers.add_parser("hunt", help="Generate a threat hunting plan")
    hunt_parser.add_argument("technique", nargs="?", help="MITRE ATT&CK technique ID (e.g., T1486)")
    hunt_parser.add_argument("-q", "--query", help="Natural language query")
    hunt_parser.add_argument("--no-llm", action="store_true", help="Skip LLM analysis")
    hunt_parser.add_argument("--time-range", default="now-24h", help="ES time range (default: now-24h)")
    hunt_parser.add_argument("-o", "--output", help="Export to file")
    hunt_parser.add_argument("-f", "--format", choices=["text", "json"], default="text", help="Output format")

    # search command
    search_parser = subparsers.add_parser("search", help="Search MITRE ATT&CK techniques")
    search_parser.add_argument("query", help="Search query")
    search_parser.add_argument("-n", "--limit", type=int, default=10, help="Max results")

    # sigma command
    sigma_parser = subparsers.add_parser("sigma", help="Browse Sigma rules")
    sigma_parser.add_argument("-t", "--technique", help="Get rules for technique ID")
    sigma_parser.add_argument("-s", "--search", help="Search rules by keyword")
    sigma_parser.add_argument("-n", "--limit", type=int, default=10, help="Max results")

    # ingest command
    subparsers.add_parser("ingest", help="Download and ingest all data sources")

    args = parser.parse_args()

    if not args.command:
        parser.print_help()
        sys.exit(0)

    cmd_map = {
        "hunt": cmd_hunt,
        "search": cmd_search,
        "sigma": cmd_sigma,
        "ingest": cmd_ingest,
    }

    asyncio.run(cmd_map[args.command](args))


if __name__ == "__main__":
    main()
