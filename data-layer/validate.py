import yaml
import sys

with open("classification.yaml") as f:
    classification = yaml.safe_load(f)

with open("dependency-map.yaml") as f:
    dependency_map = yaml.safe_load(f)

errors = []
tiers = classification["tiers"]
assets = classification["assets"]

# Every asset must reference a real tier
for name, meta in assets.items():
    if meta["tier"] not in tiers:
        errors.append(f"Asset '{name}' references unknown tier '{meta['tier']}'")

# Every dependency reference must point to a real asset
for name, deps in dependency_map["dependencies"].items():
    if name not in assets:
        errors.append(f"Dependency map references undefined asset '{name}'")
    for dep in deps.get("depends_on", []):
        if dep not in assets:
            errors.append(f"'{name}' depends_on undefined asset '{dep}'")
    for cp in deps.get("control_plane_dependencies", []):
        if cp not in assets:
            errors.append(f"'{name}' control_plane_dependencies references undefined asset '{cp}'")
        elif assets[cp]["role"] != "control-plane":
            errors.append(f"'{cp}' is listed as a control-plane dependency but its role in classification.yaml is '{assets[cp]['role']}', not 'control-plane'")

if errors:
    print("VALIDATION FAILED:")
    for e in errors:
        print(f"  - {e}")
    sys.exit(1)
else:
    print(f"OK: {len(assets)} assets, {len(tiers)} tiers, {len(dependency_map['dependencies'])} dependency entries all consistent.")
