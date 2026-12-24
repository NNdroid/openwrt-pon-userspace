#!/bin/sh

# Called by natmap whenever the mapped address changes.
#
# Arguments:
#   $1 public address, $2 public port, $3 IP4P,
#   $4 bind/private port, $5 protocol, $6 private address

. /usr/share/libubox/jshn.sh

STATUS_PATH=/var/run/natmap-nn
STATUS_FILE="$STATUS_PATH/$PPID.json"

mkdir -p "$STATUS_PATH"

json_init
json_add_string ip "$1"
json_add_string port "$2"
json_add_string ip4p "$3"
json_add_string private_port "$4"
json_add_string protocol "$5"
json_add_string private_addr "$6"

# Write to a temporary file first so LuCI never parses a half-written JSON.
tmp_file="$STATUS_FILE.tmp"
json_dump > "$tmp_file" && mv -f "$tmp_file" "$STATUS_FILE"

if [ -n "$NOTIFY_SCRIPT" ]; then
	script="$NOTIFY_SCRIPT"
	unset NOTIFY_SCRIPT

	if [ -x "$script" ]; then
		exec "$script" "$@"
	fi

	logger -p daemon.warning -t natmap-nn "notify script '$script' is not executable"
fi
