"""Static contracts for generator cache ownership and unchanged-content writes."""
from pathlib import Path
import re
import sys
sys.path.insert(0, str(Path(__file__).resolve().parent))
from verify_common import anchor, brace_body


def enclosing_function(text, offset):
    """Name of the top-level function whose body contains offset."""
    head = text[:offset]
    match = None
    for match in re.finditer(r"(?m)^(?:static\s+)?[A-Za-z_][\w\s\*<>]*?\b(\w+)\s*\([^;{}]*\)\s*\{", head):
        pass
    assert match is not None, "no enclosing function found"
    return match.group(1)


root = Path(__file__).resolve().parents[1] / "src/Shadow.framework"
dpkg = (root / "DpkgRulesGenerator.m").read_text()
system = (root / "SystemRulesGenerator.m").read_text()

# One helper reads CFBundleURLSchemes, type-guarded at every level so a
# malformed Info.plist cannot raise in `shdw -g`. Both harvests route through it.
assert (dpkg + system).count("CFBundleURLSchemes") == 1, (
    "CFBundleURLSchemes must be read in exactly one helper")
off = dpkg.index("CFBundleURLSchemes")
scope = dpkg[max(0, off - 2000):off + 2000]
for cls in ("NSArray", "NSDictionary", "NSString"):
    assert f"isKindOfClass:[{cls} class]" in scope, (
        f"URL-scheme harvest lacks a {cls} type guard")
scheme_helper = enclosing_function(dpkg, off)
assert re.search(rf"\b{scheme_helper}\s*\(", system), "installed-apps harvest must use the shared URL-scheme helper"

# Write-if-changed exists once: compare, mkdir, write atomically. Every
# generator writer goes through it; the system writer keeps its identity gate.
write_body_re = re.compile(r"writeToFile:\s*path\s*atomically:\s*YES")
matches = list(write_body_re.finditer(dpkg + system))
assert len(matches) == 1, "ruleset writes must all go through one helper"
text = dpkg + system
write_off = matches[0].start()
helper_file = dpkg if write_off < len(dpkg) else system
local_off = write_off if write_off < len(dpkg) else write_off - len(dpkg)
helper_scope = helper_file[max(0, local_off - 1500):local_off + 200]
assert "createDirectoryAtPath:" in helper_scope and "isEqual:" in helper_scope, (
    "write helper must compare, create the directory and write atomically")
write_helper = enclosing_function(helper_file, local_off)
assert re.search(rf"\b{write_helper}\s*\(", dpkg) and re.search(rf"\b{write_helper}\s*\(", system), (
    "both generators must use the shared write-if-changed helper")
assert write_helper in brace_body(dpkg, "writeDpkgRuleset")
for method in ("writeSystemRuleset", "writeInstalledAppsRuleset"):
    assert write_helper in brace_body(system, f"+ (NSInteger){method}"), (
        f"{method} must use the shared write-if-changed helper")

# Generated rulesets (Author == SHDWRulesetAuthor) are broad by design and must
# not feed the curated installed-apps harvest.
apps = brace_body(system, "+ (NSDictionary *)generateInstalledAppsRuleset")
author = anchor(apps, 'objectForKey:@"Author"')
assert anchor(apps, "SHDWRulesetAuthor", author) > author, (
    "the curated harvest must skip generated rulesets")

# Procursus installs its dpkg database under <jbroot>/var/lib/dpkg. JBPath
# must map /var/lib/ as well as Library/usr/Applications, or the generator
# and watcher silently probe the stock (absent) path on rootless.
jbpath = (root / "JBPath.m").read_text()
assert re.search(r'hasPrefix:\s*@"/var/lib/"', jbpath), (
    "rootless JBPath must map /var/lib/ into the jbroot")
assert '"/var/lib/dpkg/info"' in dpkg, (
    "the shared dpkg dir list must include the rootless jbroot path")
print("verify-rules-generation: generator cache and stable-write contracts passed (static)")
