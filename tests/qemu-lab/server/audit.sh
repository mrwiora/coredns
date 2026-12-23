#!/bin/sh
# Checks on the server's own database, after the client's scenarios.
. "$LABTEST_LIB"
count() { sqlite3 -readonly "$1" "SELECT count(*) FROM audit_log WHERE $2"; }
at_least_one() {
	n=$(count "$2" "$3")
	if [ "${n:-0}" -ge 1 ]; then lt_ok "$1"; else lt_fail "$1" expected=">=1 rows" got="$n"; fi
}
none() {
	n=$(count "$2" "$3")
	if [ "$n" = 0 ]; then lt_ok "$1"; else lt_fail "$1" expected="0 rows" got="$n"; fi
}
main=/var/lib/sazu/sazu.db strict=/var/lib/sazu/strict.db
at_least_one "accepted content pushes are attributed to a ZSK" $main "rcode='NOERROR' AND key_role='ZSK'"
at_least_one "accepted control changes keep the signed message" $main "rcode='NOERROR' AND key_role='KSK' AND length(message) > 100"
none "content pushes don't keep the message" $main "key_role='ZSK' AND message IS NOT NULL"
at_least_one "refused onboarding is recorded as by a candidate" $main "status='ERR_NO_DS_PUBLISHED' AND key_role='candidate'"
none "no accepted change is attributed to a candidate" $main "rcode='NOERROR' AND key_role='candidate'"
none "a rollover that is held isn't recorded as by the KSK" $main "status='ERR_ROLLOVER_PENDING' AND key_role<>'candidate'"
none "transport and rate rejections aren't recorded" $strict "status IN ('ERR_TRANSPORT_NOT_ALLOWED','ERR_RATE_LIMITED')"
if strings -n 8 $main $main-wal 2>/dev/null | grep -q 'Private-key-format\|PRIVATE KEY'; then
	lt_fail "the database holds no private key"
else
	lt_ok "the database holds no private key"
fi
lt_done
