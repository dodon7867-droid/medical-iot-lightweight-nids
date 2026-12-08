#!/usr/bin/env bash
set -euo pipefail
here=$(cd -- "$(dirname -- "$0")" && pwd)
target=${1:-root@127.0.0.1}
ssh_args=()
if [[ -n ${NIDS_SSH_KEY:-} ]]; then ssh_args=(-i "$NIDS_SSH_KEY" -o IdentitiesOnly=yes -o BatchMode=yes); fi
if [[ -n ${NIDS_KNOWN_HOSTS:-} ]]; then ssh_args+=(-o "UserKnownHostsFile=$NIDS_KNOWN_HOSTS" -o StrictHostKeyChecking=accept-new); fi
scp_args=("${ssh_args[@]}")
port=${2:-2222}
ssh "${ssh_args[@]}" -p "$port" "$target" 'command -v ucode; command -v nft; mkdir -p /opt/nids-response /tmp/nids/inbox' >/dev/null
scp "${scp_args[@]}" -O -P "$port" "$here/"{controller.uc,alert_filter.uc,stage_policy.uc,upgrade-config.uc,setup.uc,responder,release.sh,enable-remote-log.sh,devices.csv,profile_setup.uc,profile.uc,profile.json,nids-profile.init} "$target:/opt/nids-response/"
# Update final alert settings; preserve other local response settings and back up before changing.
scp "${scp_args[@]}" -O -P "$port" "$here/config.example.json" "$target:/opt/nids-response/config.example.json"
scp "${scp_args[@]}" -O -P "$port" "$here/nids-response.init" "$target:/etc/init.d/nids-response"
ssh "${ssh_args[@]}" -p "$port" "$target" 'ucode /opt/nids-response/upgrade-config.uc; cp /opt/nids-response/nids-profile.init /etc/init.d/nids-profile; chmod 755 /opt/nids-response/responder /opt/nids-response/*.sh /etc/init.d/nids-response /etc/init.d/nids-profile; /etc/init.d/nids-response enable; /etc/init.d/nids-response restart; /etc/init.d/nids-profile enable; /etc/init.d/nids-profile restart'
