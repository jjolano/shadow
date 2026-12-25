"""Pin Foundation read denials to Cocoa's absent-file read code, not the write-shaped factory."""
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
from verify_common import brace_body, anchor_pattern

HOOKS = ROOT / "src/ShadowCore.dylib/hooks/Universal"
READ_FACTORY = "fileNoSuchFileErrorForPath:"
WRITE_FACTORY = "fileNoSuchFileErrorForURL:"

# (file, selector): each denial body returns the 260 read error, never the
# write-shaped factory.
METHODS = (
    ("NSFileManager.x", "- (NSArray<NSString *> *)contentsOfDirectoryAtPath:"),
    ("NSFileManager.x", "- (NSDictionary<NSFileAttributeKey, id> *)attributesOfFileSystemForPath:"),
    ("NSFileManager.x", "- (NSDictionary<NSFileAttributeKey, id> *)attributesOfItemAtPath:"),
    ("NSURL.x", "- (BOOL)getResourceValue:"),
    ("NSURL.x", "- (NSDictionary<NSURLResourceKey, id> *)resourceValuesForKeys:"),
    ("NSURL.x", "- (BOOL)checkPromisedItemIsReachableAndReturnError:"),
    ("NSURL.x", "- (BOOL)getPromisedItemResourceValue:"),
    ("NSURL.x", "- (NSDictionary<NSURLResourceKey, id> *)promisedItemResourceValuesForKeys:"),
)

sources = {name: (HOOKS / name).read_text() for name in {name for name, _ in METHODS}}
for name, selector in METHODS:
    body = brace_body(sources[name], selector)
    assert "NSFileReadNoSuchFileError" in body, (name, selector)
    assert "NSFileWriteUnknownError" not in body, (name, selector)
    assert READ_FACTORY not in body and WRITE_FACTORY not in body, (name, selector)

print("verify-foundation-read-errors: Foundation read denials use NSFileReadNoSuchFileError (260)")
