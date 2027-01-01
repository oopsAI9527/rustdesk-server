#!/bin/bash
# run.sh <set>: compared builds always run one after another on the same machine, the order turned round each time
set -u
cd "$(dirname "$0")"; one() { python3 stress.py "$@"; }
four() { # <test> <args after the mode>
  t=$1; shift; order="before:plain after:plain before:sealed after:sealed"; [ $((R % 2)) = 0 ] && order="after:sealed before:sealed after:plain before:plain"
  for v in $order; do one $t ${v%:*} ${v#*:} "$@"; done; }
echo "cores $(nproc), memory $(free -g | awk 'NR==2{print $2}') GB, receive buffer $(cat /proc/sys/net/core/rmem_default)/$(cat /proc/sys/net/core/rmem_max), files $(ulimit -n)"
case $1 in
smoke) one scale after sealed 500 5 30; one scale before sealed 500 5 30; LOSS=0.2 DELAY=20-200 one scale after sealed 500 5 30; CHURN=0.05,0.05 one soak after sealed 500 60 3; one flood after sealed 500 hello 20000 10;;
scale50) for R in 1 2 3; do four scale 50000 60 180; one scale after mixed 50000 60 180; done;;
scale200) for R in 1 2; do four scale 100000 120 300; done; R=1; four scale 200000 240 480;;
storm) for R in 1 2; do four storm 10000 20; four storm 50000 60; done; R=1; four storm 100000 120;;
buffer) for R in 1 2; do four storm 50000 60; for v in "after plain" "after sealed"; do RMEM=52428800 one storm $v 50000 60; done; done;;
swap) for n in 10000 50000; do one swap before sealed $n 60 after; one swap after sealed $n 60 before; one swap before plain $n 60 after; one swap after plain $n 60 before; done;;
flood) for R in 1 2; do for k in "hello 20000" "hello 60000" "junk 60000" "data 60000" "plain 20000"; do four flood 2000 $k 60; done; done;;
net) for R in 1 2; do for l in 0.05 0.2 0.5; do export LOSS=$l DELAY=20-200; four scale 5000 20 300; done; done;;
soak) export CHURN=0.02,0.01; one soak after sealed 5000 9000 3; one soak before plain 5000 3600 3; one soak after plain 5000 3600 3;;
capacity) export PIN=1; L=6000,4000,3000,2000,1500,1000,700,500,350
  for R in 1 2 3; do for v in "before plain" "after plain" "after sealed"; do one capacity $v 20000 30 $L; done; done;;
collapse) export PIN=1; for v in "after plain" "after sealed"; do one scale $v 200000 240 600; done; TEST_HBBS=no one scale after sealed 200000 240 900; one scale after sealed 150000 240 420;;
stormbig) export PIN=1; for v in "after plain" "after sealed"; do one storm $v 100000 120; one storm $v 200000 240; done; TEST_HBBS=no one storm after sealed 200000 240;;
smallbuf) sudo sysctl -qw net.core.rmem_default=212992; for R in 1 2; do four storm 50000 60; done;;
bench) for i in 1 2 3; do $W/sealload bench; NOINIT=1 $W/sealload bench; done;;
core1) export PIN=0:1-3; for n in 50000 100000; do for v in "old sealed" "after sealed" "after plain"; do one storm $v $n $((n / 833)); done; done;;
core2) export PIN=0-1:2-3; for v in "old sealed" "after sealed" "after plain" "after sealed" "old sealed"; do one storm $v 100000 120; done; for v in "old sealed" "after sealed"; do one storm $v 50000 60; done;;
core3) export PIN=0-2:3; for v in "old sealed" "after sealed" "after plain" "after sealed" "old sealed"; do one storm $v 100000 120; done;;
core4) for n in 100000 200000; do for v in "old sealed" "after sealed" "after plain" "after sealed"; do one storm $v $n $((n / 833)); done; done;;
over) for p in 0:1-3 0-1:2-3; do export PIN=$p; for k in "hello 60000" "junk 60000" "data 60000" "plain 20000"; do for v in old after; do one flood $v sealed 10000 $k 60; done; done; done;;
long) for l in 0.05 0.2; do for v in old after; do LOSS=$l DELAY=20-200 one scale $v sealed 5000 20 300; done; done; CHURN=0.02,0.01 one soak after sealed 5000 7200 3;;
out2) export PIN=0-1:2-3 PROBE=200; for v in "old sealed" "after sealed" "before plain" "after plain" "after sealed" "old sealed"; do one outage $v 50000 60 5; done; CLIENT=old one outage after sealed 50000 60 5; for v in "old sealed" "after sealed"; do one outage $v 100000 120 5; done;;
out3) export PIN=0-2:3 PROBE=200; for v in "old sealed" "after sealed" "before plain" "after sealed" "old sealed"; do one outage $v 50000 60 5; done; for v in "old sealed" "after sealed"; do one outage $v 50000 60 20; done;;
rst1) export PIN=0:1-3 PROBE=200; for n in 50000 100000; do for v in "old sealed" "after sealed" "before plain" "after plain"; do one storm $v $n $((n / 833)); done; done;;
rst2) export PIN=0-1:2-3 PROBE=200; for n in 50000 100000 200000; do for v in "old sealed" "after sealed" "before plain" "after sealed"; do one storm $v $n $((n / 833)); done; done;;
plain6) export PIN=0-1:2-3 PROBE=200; for R in 1 2 3; do for v in "before plain" "after plain" "after sealed"; do one outage $v 50000 60 5; done; done;;
out20) export PIN=0-2:3 PROBE=200; for R in 1 2; do for v in "before plain" "old sealed" "after sealed"; do one outage $v 50000 60 20; done; done;;
proof) export PROBE=200; for p in 0:1-3 0-1:2-3; do export PIN=$p; for v in "old sealed" "after sealed" "before plain"; do LOSS=0.05 CHURN=0,0.02 one flood $v 5000 proof 3000 120; done; done;;
loss) export PROBE=200; for l in 0.05 0.2; do for v in "old sealed" "after sealed" "before plain"; do LOSS=$l DELAY=20-200 one scale $v 5000 20 300; done; done; export PIN=0-1:2-3; for v in "old sealed" "after sealed" "before plain"; do LOSS=0.05 one scale $v 50000 60 300; done;;
long2) export PROBE=50 CHURN=0.02,0.01; one soak after sealed 5000 7200 3; one soak before plain 5000 1800 3; one soak after plain 5000 1800 3;;
smoke5) export PIN=0-1:2-3 PROBE=100; for v in "old sealed" "after sealed" "before plain"; do one outage $v 2000 5 10; done; one storm after sealed 2000 5; CHURN=0,0.02 one flood after sealed 2000 proof 3000 20;;
smoke4) $W/sealload bench; NOINIT=1 $W/sealload bench; PIN=0-1:2-3 one storm after sealed 2000 5; one storm old sealed 2000 5;;
smoke2) PIN=1 one capacity after sealed 2000 10 2000,1000,500;;
esac
echo "SET-$1-DONE"
