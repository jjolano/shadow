"""Compile the identifier arrays and check they are NUL-terminated, non-empty and unique."""
import os
from pathlib import Path
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]
header = root / "src/ShadowCore.dylib/hooks/Universal/jb-identifiers.h"
symbols = ("shdw_jb_nsuserdefaults_suites", "shdw_jb_preference_domain_ids")


source = '#include <stdio.h>\n#include <stdlib.h>\n#include <string.h>\n#include <assert.h>\n#include "%s"\nint main(void) {\n' % header
for symbol in symbols:
    source += """
    assert(%(symbol)s[sizeof(%(symbol)s) / sizeof(%(symbol)s[0]) - 1] == NULL);
    for(size_t i = 0; i + 1 < sizeof(%(symbol)s) / sizeof(%(symbol)s[0]); i++) {
        assert(%(symbol)s[i] && %(symbol)s[i][0]);
        for(size_t j = i + 1; j + 1 < sizeof(%(symbol)s) / sizeof(%(symbol)s[0]); j++)
            assert(strcmp(%(symbol)s[i], %(symbol)s[j]) != 0);
    }
""" % {"symbol": symbol}
source += "return 0; }\n"
with tempfile.TemporaryDirectory() as tmp:
    driver, binary = Path(tmp) / "driver.c", Path(tmp) / "driver"
    driver.write_text(source)
    subprocess.run([os.environ.get("CC", "cc"), "-std=c99", "-Wall", "-Wextra",
                    "-Werror", str(driver), "-o", str(binary)], check=True)
    subprocess.run([str(binary)], check=True)
print("verify-jb-identifiers: both identifier arrays are NUL-terminated, non-empty and unique")
