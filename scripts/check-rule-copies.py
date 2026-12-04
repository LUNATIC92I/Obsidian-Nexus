"""The Helm chart's alert rules repeat the platform-neutral groups of the Compose rules: fail when they differ."""
import sys

import yaml

compose = {g["name"]: g for g in yaml.safe_load(open("infrastructure/monitoring/prometheus/rules/onx.yml"))["groups"]}
chart = {g["name"]: g for g in yaml.safe_load(open("infrastructure/helm/obsidian-nexus/files/prometheus-rules.yml"))["groups"]}
bad = [n for n in ("onx-api", "onx-security") if compose.get(n) != chart.get(n)]
if bad:
    sys.exit(f"groups differ between the Compose and Helm alert rules: {', '.join(bad)}")
print("alert rule copies match")
