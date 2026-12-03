#!/usr/bin/env bash

set -u

hosts=(
    uvxytdlp
    transmission
    gist.gitcodo
    hn
    cartesian
    torrentbox
    gitcodo
    couchbox
    wake
    hnfavorites
    mails
    sanhost
    showrss
    jupyter
    audiobooks
    music
)

printf "%-24s %-10s %-12s\n" "HOST" "HTTP" "TIME"
printf '%-24s %-10s %-12s\n' "------------------------" "----------" "------------"

for host in "${hosts[@]}"; do
    result=$(curl -k -sS -o /dev/null \
        --connect-timeout 3 \
        --max-time 10 \
        -w '%{http_code} %{time_total}' \
        "https://${host}.hub/" 2>/dev/null) || result="FAILED"

    read -r status elapsed <<< "$result"

    printf "%-24s %-10s %-12s\n" \
        "${host}.hub" "$status" "${elapsed:-—}"
done
