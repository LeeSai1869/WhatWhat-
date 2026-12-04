#!/bin/bash
export PATH="/opt/homebrew/bin:/usr/local/bin:$PATH"
cd "$(dirname "$0")/../../.." || exit 1
printf 'BTC Miner\n\n'
printf '1) Shared nonce benchmark on mainnet headers\n'
printf '2) Mine three blocks on local Bitcoin Core regtest\n'
printf '3) Verify mainnet genesis header\n'
printf '4) Quit\n\n'
read -r -p 'Choose an option: ' choice
case "$choice" in
    1) python3 miner.py --mainnet-batch --attempts 1000000 --batch-size 4096 ;;
    2)
        read -r -p 'Regtest receiving address (Return for test output): ' address || exit 1
        if [[ -n "$address" ]]; then
            python3 regtest.py --blocks 3 --payout-address="$address"
        else
            python3 regtest.py --blocks 3
        fi
        ;;
    3) python3 miner.py --verify-genesis ;;
    4) exit 0 ;;
    *) printf 'Unknown option.\n' ;;
esac
status=$?
read -r -p 'Press Return to close. ' _
exit "$status"
