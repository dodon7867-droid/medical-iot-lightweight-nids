#!/bin/sh
set -eu
uci set system.@system[0].log_ip=10.0.40.10
uci set system.@system[0].log_port=514
uci set system.@system[0].log_remote=1
uci commit system
/etc/init.d/log restart
