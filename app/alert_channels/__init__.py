"""Alert channels: operator-only config, per-type adapters and delivery state.

Config comes from the file named by PHOTOPHORE_ALERT_CHANNELS (TOML, mode
0640 or stricter). Secrets live only in files named by *_file keys. The
web UI never edits channels and never shows a secret.
"""
from .adapters import (
    Outbound,
    alert_notice,
    build_http,
    digest_notice,
    send_channel,
    test_notice,
)
from .channels import (
    Channel,
    ChannelConfigError,
    Notice,
    find_channel,
    has_channels,
    legacy_channel,
    load_all_channels,
    load_channels,
    mask_target,
    parse_url,
)
from .render import clean
from .secretfile import SecretFileError, read_secret_file

__all__ = [
    "Channel",
    "ChannelConfigError",
    "Notice",
    "Outbound",
    "SecretFileError",
    "alert_notice",
    "build_http",
    "clean",
    "digest_notice",
    "find_channel",
    "has_channels",
    "legacy_channel",
    "load_all_channels",
    "load_channels",
    "mask_target",
    "parse_url",
    "read_secret_file",
    "send_channel",
    "test_notice",
]
