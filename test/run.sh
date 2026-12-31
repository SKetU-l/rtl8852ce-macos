#!/bin/bash
# run.sh WIFITEST FIRMWARE: all tests, JOBS (default 6) at a time; logs in build/logs
test=$1 fw=$2
logs=build/logs
export test fw logs
rm -rf "$logs"
mkdir -p "$logs"

one() {
	if [ "$1" = sae_python ]; then
		python3 -I test/t_sae.py "$test" "$fw"
	else
		"$test" "$fw" "$1"
	fi > "$logs/$1.log" 2>&1 < /dev/null
	local result=$?
	[ $result = 0 ] || touch "$logs/failed"
	echo "$1: $(grep -E '[0-9]+ (checks|exchanges), [0-9]+ failed' "$logs/$1.log" | tail -1) (exit $result)"
}
export -f one

printf '%s\n' roaming wpa3_keep wifi6 wpa3 robust aggregation left variants oom_wpa3 oom crypto net rounds \
	sae_python | xargs -n 1 -P "${JOBS:-6}" bash -c 'one "$0"'
[ ! -e "$logs/failed" ] && echo "all good"
