# VPNGate long-term subscription

Every 3 hours GitHub Actions regenerates `sub.yaml` from the public
VPN Gate list (JP/KR main pools, TW/US thin pools, SG when present),
ranking nodes by ip-api hosting/proxy verdicts and TCP reachability.
If a run finds fewer than 10 usable nodes it fails without overwriting
the previous subscription.

## Mode A: public repo (simplest)

Subscription URL (fixed forever):

    https://raw.githubusercontent.com/<user>/<repo>/main/sub.yaml

Anyone who finds the repo can use the same public volunteer nodes.
The file contains no personal credentials.

## Mode B: private repo + secret gist (private URL)

1. Keep this repo private.
2. Create a secret gist containing a file named `sub.yaml`.
3. Create a classic personal access token with only the `gist` scope.
4. In this repo's Settings -> Secrets and variables -> Actions, add
   `GIST_ID` (the gist id) and `GIST_TOKEN` (the token).
5. Subscription URL (fixed, unguessable):

       https://gist.githubusercontent.com/<user>/<gist_id>/raw/sub.yaml

In FlClash, set the subscription auto-update interval to 3 hours or less.
Client core must be Mihomo >= 1.19.34 for OpenVPN nodes.
