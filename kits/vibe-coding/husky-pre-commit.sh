#!/bin/sh
# luregate:hook:start
if command -v luregate >/dev/null 2>&1; then
  luregate check --staged || exit $?
else
  echo "luregate: CLI not found on PATH (install @luregate/cli or run: luregate hooks uninstall --husky --apply)." >&2
  exit 2
fi
# luregate:hook:end
