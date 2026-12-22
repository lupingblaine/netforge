from difflib import SequenceMatcher, unified_diff


def contexts(lines):
    section = ""
    for line in lines:
        if not line.startswith(" "):
            section = line
        yield (
            "interfaces"
            if section.startswith("interface ")
            else "routing"
            if section.startswith(("router ", "ip route "))
            else "global"
        )


def compare(before, after, label="golden"):
    a, b = before.splitlines(), after.splitlines()
    diff = "\n".join(unified_diff(a, b, fromfile=label, tofile="running", lineterm=""))
    counts = {"added": 0, "removed": 0, "modified": 0}
    ca, cb = list(contexts(a)), list(contexts(b))
    areas = set()
    for tag, i, j, k, l in SequenceMatcher(None, a, b, autojunk=False).get_opcodes():
        if tag == "equal":
            continue
        common = min(j - i, l - k)
        counts["modified"] += common
        counts["added"] += l - k - common
        counts["removed"] += j - i - common
        areas.update(ca[i:j] + cb[k:l])
    summary = ", ".join(f"{n} {name}" for name, n in counts.items() if n)
    return diff, summary + " / " + ", ".join(sorted(areas)) if diff else "Clean"


def drift(history):
    _, s = history[0]
    golden = s.device.golden
    diff, summary = compare(golden, s.config)
    first = None
    for stamp, snap in history:
        if snap.config.splitlines() == golden.splitlines():
            break
        first = stamp
    prev = (
        compare(history[1][1].config, s.config, "previous")
        if len(history) > 1
        else ("", "No previous snapshot")
    )
    return {
        "host": s.device.hostname,
        "first": first,
        "summary": summary,
        "diff": diff,
        "previous": prev[0],
        "change": prev[1],
    }
