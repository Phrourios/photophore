"""The hub version shared by manifests and the Integrations page."""

import re

VERSION = "0.4.0rc2"

# Integration manifests use plain X.Y.Z (the SDK contract has no pre-release
# form), so a release candidate describes itself by its release number.
RELEASE = re.match(r"\d+\.\d+\.\d+", VERSION).group(0)
