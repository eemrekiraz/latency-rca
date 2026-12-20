#!/bin/sh
# Builds and starts the lab, then gives lab-disk.slice (orders + noisy-io) a
# shared IOPS budget on the disk that holds ./data.
set -eu
cd "$(dirname "$0")"
IOPS="${LAB_IOPS:-800}"
mkdir -p data
docker compose up -d --build
DEV=$(findmnt -no SOURCE -T data | sed 's/\[.*//')
systemctl set-property --runtime lab-disk.slice "IOReadIOPSMax=${DEV} ${IOPS}" "IOWriteIOPSMax=${DEV} ${IOPS}"
CG=$(systemctl show -p ControlGroup --value lab-disk.slice)
echo "lab-disk.slice io.max: $(cat "/sys/fs/cgroup$CG/io.max")"
echo "waiting for orders to create its data files..."
for i in $(seq 1 120); do
  ip=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' orders)
  if curl -fs "http://$ip:8080/health" >/dev/null 2>&1; then echo "lab ready, orders at $ip:8080"; exit 0; fi
  sleep 1
done
echo "orders did not come up" >&2; exit 1
