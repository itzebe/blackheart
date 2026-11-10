#!/usr/bin/env python3
"""Validate BLACKHEART skills and agents: frontmatter parses, required fields present,
names unique, and each agent's declared skills exist. Exit non-zero on any problem."""
import os, re, sys, glob

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SKILLS_DIR = os.path.join(ROOT, "skills")
AGENTS_DIR = os.path.join(ROOT, "agents")

FM = re.compile(r"^---\s*\n(.*?)\n---\s*\n", re.S)

def parse_frontmatter(path):
    text = open(path, encoding="utf-8").read()
    m = FM.match(text)
    if not m:
        return None, text
    block = m.group(1)
    # Minimal YAML: `key: value` and `key:` followed by `- item` lists / inline [a, b].
    data, cur, curlist = {}, None, False
    for line in block.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if line.lstrip().startswith("- ") and curlist:
            data[cur].append(line.strip()[2:].strip())
            continue
        if ":" in line:
            k, _, v = line.partition(":")
            k = k.strip(); v = v.strip()
            if v == "":
                data[k] = []; cur = k; curlist = True
            elif v.startswith("[") and v.endswith("]"):
                data[k] = [x.strip() for x in v[1:-1].split(",") if x.strip()]; curlist = False
            else:
                data[k] = v.strip('"').strip("'"); curlist = False
    return data, text[m.end():]

def main():
    errors = []
    skills = {}
    for skill_md in sorted(glob.glob(os.path.join(SKILLS_DIR, "*", "SKILL.md"))):
        name_dir = os.path.basename(os.path.dirname(skill_md))
        fm, body = parse_frontmatter(skill_md)
        if fm is None:
            errors.append(f"{skill_md}: missing YAML frontmatter"); continue
        for req in ("name", "description"):
            if not fm.get(req):
                errors.append(f"{skill_md}: missing '{req}'")
        if fm.get("name") != name_dir:
            errors.append(f"{skill_md}: frontmatter name '{fm.get('name')}' != dir '{name_dir}'")
        if len(body.strip()) < 200:
            errors.append(f"{skill_md}: body too short")
        skills[fm.get("name", name_dir)] = skill_md

    agents = {}
    for agent_md in sorted(glob.glob(os.path.join(AGENTS_DIR, "*.md"))):
        stem = os.path.basename(agent_md)[:-3]
        fm, body = parse_frontmatter(agent_md)
        if fm is None:
            errors.append(f"{agent_md}: missing YAML frontmatter"); continue
        for req in ("name", "description"):
            if not fm.get(req):
                errors.append(f"{agent_md}: missing '{req}'")
        if fm.get("name") != stem:
            errors.append(f"{agent_md}: frontmatter name '{fm.get('name')}' != file '{stem}'")
        if len(body.strip()) < 200:
            errors.append(f"{agent_md}: body (system prompt) too short")
        for s in fm.get("skills", []) or []:
            if s not in skills:
                errors.append(f"{agent_md}: references unknown skill '{s}'")
        agents[fm.get("name", stem)] = agent_md

    print(f"skills: {len(skills)}  agents: {len(agents)}")
    for e in errors:
        print("ERROR:", e)
    if len(agents) != 11:
        errors.append(f"expected 11 agents, found {len(agents)}")
    if errors:
        print(f"\nFAILED: {len(errors)} problem(s)")
        sys.exit(1)
    print("OK: skills and agents valid")

if __name__ == "__main__":
    main()
