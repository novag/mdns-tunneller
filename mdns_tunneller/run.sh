#!/bin/sh
# Start mdns-tunneller with the app's options from /data/options.json.
set -eu

OPTIONS="${OPTIONS:-/data/options.json}"

mode=$(jq -r '.mode' "$OPTIONS")
address=$(jq -r '.address' "$OPTIONS")
interface=$(jq -r '.interface // ""' "$OPTIONS")
verbose=$(jq -r '.verbose // false' "$OPTIONS")

if [ -z "$interface" ]; then
    # The interface that holds the default route is the LAN one.
    interface=$(ip -o route show default 2>/dev/null | awk '{for (i = 1; i < NF; i++) if ($i == "dev") { print $(i + 1); exit }}')
    if [ -z "$interface" ]; then
        echo "No default route found; set the option 'interface'." >&2
        exit 1
    fi
    echo "Using interface $interface (default route)"
fi

set -- "$mode" --addr "$address" --interface "$interface"
for service in $(jq -r '.services[]?' "$OPTIONS"); do
    set -- "$@" --service "$service"
done
if [ "$verbose" = "true" ]; then
    set -- "$@" --verbose
fi

exec /usr/bin/mdns-tunneller "$@"
