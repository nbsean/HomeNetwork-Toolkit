# OpenClash data file

This directory holds the single data file the router-side compiler reads:

- [HomeNet-v4.skeleton.yaml](HomeNet-v4.skeleton.yaml): the fixed skeleton
  (ports, DNS layout, rule-set declarations) the intent compiler fills in.
  It is installed as `/usr/share/homenet/openclash/HomeNet-v4.skeleton.yaml`
  and never embedded in the binary.

Your own configuration lives on the router in `/etc/homenet/`
(`intent.json` and the write-only `secrets.yaml` credential store). Create
it from the console: adopt the OpenClash configuration you already run, or
create a fresh configuration with your subscription and nodes. See the
top-level [README](../README.md).
