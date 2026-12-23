#!/bin/bash
# The zone owner's side of the lab: cases.sh <scenario>. State (keys, zone
# files) is kept in $W from one scenario to the next.
. "$LABTEST_LIB"

W=$LT_RUN_DIR/work
mkdir -p "$W" && cd "$W" || exit 1
T=$SERVER_IP:53
STRICT=$SERVER_IP:5300
export SSL_CERT_FILE=/etc/sazu/cert.pem
Z=shop.test.

# --- helpers

tail1() { printf '%s' "$1" | tail -n 3 | tr '\n"' "| " | tail -c 300; }

accepted() { # description, command...
	local d=$1 out; shift
	if out=$("$@" 2>&1); then lt_ok "$d"; else lt_fail "$d" expected="exit 0" got="$(tail1 "$out")"; fi
	printf '%s\n' "$out" >&2
}
refused() { # description, pattern, command...
	local d=$1 p=$2 out rc; shift 2
	out=$("$@" 2>&1); rc=$?
	printf '%s\n' "$out" >&2
	if [ $rc -ne 0 ] && printf '%s' "$out" | grep -q -- "$p"; then lt_ok "$d"; else lt_fail "$d" expected="refused: $p" got="exit $rc: $(tail1 "$out")"; fi
}
prints() { # description, pattern, command... (exit status 0)
	local d=$1 p=$2 out; shift 2
	if out=$("$@" 2>&1) && printf '%s' "$out" | grep -q -- "$p"; then lt_ok "$d"; else lt_fail "$d" expected="$p" got="$(tail1 "$out")"; fi
	printf '%s\n' "$out" >&2
}
same() { # description, want, got
	if [ "$2" = "$3" ]; then lt_ok "$1"; else lt_fail "$1" expected="$2" got="$3"; fi
}

ask() { dig +norec +time=3 +tries=2 "@$SERVER_IP" "$@"; }
short() { ask +short "$@"; }
status() { ask "$@" | sed -n 's/.*status: \([A-Z]*\),.*/\1/p'; }
version() { short TXT "_sazu-version.$1" | tr -d '"'; }
serial() { short SOA "$1" | awk '{print $3}'; }
key_sig_expiry() { ask +dnssec DNSKEY "$1" | awk '$4=="RRSIG" && $5=="DNSKEY" {print $9}' | sort | tail -n 1; }

resolve() { # dig arguments...: with a resolver that has nothing cached
	pkill -x unbound; while pgrep -x unbound >/dev/null; do sleep 0.1; done
	unbound -c /etc/unbound/lab.conf >&2
	dig +time=10 +tries=2 +dnssec -p 5353 @127.0.0.1 "$@" 2>&1
}

# validated asks an unmodified validating resolver that starts from the lab's
# root, so the whole chain and every proof is checked by other software.
validated() { # description, pattern in the reply, dig arguments...
	local d=$1 p=$2 out; shift 2
	out=$(resolve "$@")
	if printf '%s' "$out" | grep -q '^;; flags:.* ad[ ;]' && printf '%s' "$out" | grep -q -- "$p"; then lt_ok "$d"
	else lt_fail "$d" expected="ad flag and $p" got="$(printf '%s' "$out" | grep -m3 'status:\|flags:\|EDE' | tr '\n"' '| ')"; fi
	printf '%s\n' "$out" >&2
}
insecure() { # description, pattern in the reply, dig arguments...
	local d=$1 p=$2 out; shift 2
	out=$(resolve "$@")
	if printf '%s' "$out" | grep -q 'status: NOERROR' && ! printf '%s' "$out" | grep -q '^;; flags:.* ad[ ;]' &&
		printf '%s' "$out" | grep -q -- "$p"; then lt_ok "$d"
	else lt_fail "$d" expected="NOERROR without ad, and $p" got="$(printf '%s' "$out" | grep -m3 'status:\|flags:' | tr '\n"' '| ')"; fi
	printf '%s\n' "$out" >&2
}

parent() { sazulab registrar -parent "$PARENT_IP:8080" "$@"; }

mkzone() { # zone, serial, further records on stdin -> $1zone
	{
		cat <<-ZONE
		\$ORIGIN $1
		@    60 IN SOA ns1 hostmaster $2 3600 900 604800 60
		@    60 IN NS  ns1
		ns1  60 IN A   $SERVER_IP
		www  60 IN A   192.0.2.10
		ZONE
		cat
	} >"$1zone"
}
onboard() { # zone, target: new keys, DS and delegation at the parent, trust
	sazuctl keygen -zone "$1" -role ksk -out "$1ksk" && sazuctl keygen -zone "$1" -role zsk -out "$1zsk" &&
		parent -zone "$1" -ns "$SERVER_IP" -ksk "$1ksk" &&
		sazuctl publish-trust -zone "$1" -key "$1ksk" -zsk-key "$1zsk" -target "$2"
}
publish() { sazuctl publish-zone -zone "$1" -zsk-key "$1zsk" -zonefile "$1zone" -target "$2" "${@:3}"; }

alerts() { cat /var/lib/sink/alerts.log 2>/dev/null; }
alerted() { # description, seconds, number of matching lines to exceed, pattern
	local d=$1 end=$(($(date +%s) + $2)) n
	while n=$(alerts | grep -c -- "$4"); [ "$n" -le "$3" ] && [ "$(date +%s)" -lt "$end" ]; do sleep 1; done
	if [ "$n" -gt "$3" ]; then lt_ok "$d"; else lt_fail "$d" expected="> $3 of $4" got="$n; $(tail1 "$(alerts)")"; fi
}
seen() { alerts | grep -c -- "$1"; }

# --- scenarios

onboarding() {
	sazuctl keygen -zone $Z -role ksk -out ${Z}ksk >&2
	sazuctl keygen -zone $Z -role zsk -out ${Z}zsk >&2
	sazuctl keygen -zone $Z -role ksk -out other-ksk >&2
	trust="sazuctl publish-trust -zone $Z -key ${Z}ksk -zsk-key ${Z}zsk -target $T"
	same "an unknown zone has version 0" 0 "$(version $Z)"
	refused "onboarding without a DS is refused" "no DS record published" $trust
	parent -zone $Z -ns "$SERVER_IP" -ksk other-ksk
	refused "onboarding with another key's DS is refused" "not for this key" $trust
	parent -zone $Z -ns "$SERVER_IP" -digest 1 -ksk ${Z}ksk
	refused "onboarding with only a SHA-1 DS is refused" ERR_WEAK_DS_DIGEST $trust
	same "refused attempts leave nothing behind" 0 "$(version $Z)"
	parent -zone $Z -ns "$SERVER_IP" -ksk ${Z}ksk
	accepted "onboarding with the DS at the parent" $trust
	same "onboarding makes it version 1" 1 "$(version $Z)"
	same "a zone without content has a DNSKEY RRset" 2 "$(short DNSKEY $Z | wc -l)"
	same "a zone without content answers SERVFAIL otherwise" SERVFAIL "$(status A www.$Z)"

	mkzone $Z 1 <<-ZONE
	*.wild 60 IN A 192.0.2.20
	alias  60 IN CNAME www
	txt    60 IN TXT "first"
	ZONE
	accepted "first content push" publish $Z "$T"
	validated "resolver validates an address" "192\.0\.2\.10" A www.$Z
	validated "resolver validates a CNAME" "192\.0\.2\.10" A alias.$Z
	validated "resolver validates a wildcard" "192\.0\.2\.20" A any.wild.$Z
	validated "resolver validates NXDOMAIN" "status: NXDOMAIN" A nope.$Z
	validated "resolver validates NODATA" "status: NOERROR" MX www.$Z
	validated "resolver validates an empty non-terminal" "status: NOERROR" A wild.$Z

	accepted "onboarding below a level that is no zone (shop.co.test)" onboard shop.co.test. "$T"
	mkzone shop.co.test. 1 </dev/null
	accepted "its content" publish shop.co.test. "$T"
	validated "resolver validates it" "192\.0\.2\.10" A www.shop.co.test.
	accepted "onboarding below a delegation without glue (shop.noglue)" onboard shop.noglue. "$T"
	mkzone shop.noglue. 1 </dev/null
	accepted "its content" publish shop.noglue. "$T"
	validated "resolver validates it, too" "192\.0\.2\.10" A www.shop.noglue.
}

# Several server blocks on one address, DNS over TLS, and a reload.
blocks() {
	accepted "onboarding at the port's second server block" onboard second.test. "$T"
	mkzone second.test. 1 </dev/null
	accepted "its content" publish second.test. "$T"
	validated "resolver validates it" "192\.0\.2\.10" A www.second.test.
	mkzone second.test. 10 <<<"dot 60 IN TXT over-tls"
	sazuctl publish-zone -zone second.test. -zsk-key second.test.zsk -zonefile second.test.zone | grep -A1 'wire bytes' | tail -n 1 >dot.hex
	prints "a push over DNS over TLS is accepted" "^NOERROR$" sazulab send -tls -target server.lab:853 <dot.hex
	validated "and served on port 53" over-tls TXT dot.second.test.
}

# after a reload of the Corefile
reloaded() {
	validated "content survives a reload" over-tls TXT dot.second.test.
	prints "a replay from before the reload is refused" "REFUSED ERR_STALE_SERIAL" sazulab send -target "$T" <dot.hex
	mkzone second.test. 1 <<<"dot 60 IN TXT reloaded"
	accepted "publish after the reload" publish second.test. "$T"
	validated "it is served" reloaded TXT dot.second.test.
}

content() {
	before=$(serial $Z)
	mkzone $Z 1 <<-ZONE
	txt    60 IN TXT "second"
	new    60 IN A 192.0.2.30
	ZONE
	accepted "update: changed, new and removed records" publish $Z "$T"
	validated "the changed record is served" second TXT txt.$Z
	validated "the new record is served" "192\.0\.2\.30" A new.$Z
	validated "a removed record is gone" "status: NXDOMAIN" A alias.$Z
	same "the serial moved on by one" $((before + 1)) "$(serial $Z)"

	# Replay: the exact bytes of an accepted push, sent again.
	mkzone $Z $((before + 10)) </dev/null
	sazuctl publish-zone -zone $Z -zsk-key ${Z}zsk -zonefile ${Z}zone | grep -A1 'wire bytes' | tail -n 1 >captured.hex
	prints "a push signed offline is accepted" "^NOERROR$" sazulab send -target "$T" <captured.hex
	prints "the same bytes again are refused" "REFUSED ERR_STALE_SERIAL" sazulab send -target "$T" <captured.hex

	mkzone $Z 1 <<<"nsec 60 IN A 192.0.2.40"
	accepted "push with an NSEC chain" publish $Z "$T" -denial-of-existence nsec
	validated "NXDOMAIN with NSEC" "IN[[:space:]]NSEC[[:space:]]" A nope.$Z
	mkzone $Z 1 <<-ZONE
	insecure    60 IN NS ns.insecure
	ns.insecure 60 IN A  192.0.2.99
	ZONE
	accepted "push with NSEC3 opt-out and an unsigned delegation" publish $Z "$T" -nsec3-opt-out
	# A resolver checks an opt-out proof, but must not set AD for it (RFC 5155,
	# section 9.2); one that is wrong would be answered with SERVFAIL.
	insecure "the delegation has provably no DS" "IN[[:space:]]NSEC3[[:space:]]" DS insecure.$Z
	n=$(ask +dnssec A x.insecure.$Z | grep -c '[[:space:]]NSEC3[[:space:]]')
	if [ "$n" -ge 2 ]; then lt_ok "its referral carries the opt-out proof"; else lt_fail "its referral carries the opt-out proof" expected=">=2 NSEC3" got="$n"; fi

	rm -f shop.yaml
	accepted "init-zone writes a YAML zone" sazuctl init-zone -zone $Z -out shop.yaml
	accepted "publish it" sazuctl publish-zone -zone $Z -zsk-key ${Z}zsk -zonefile shop.yaml -target "$T"
	validated "it is served" "203\.0\.113\.10" A www.$Z

	mkzone $Z 1 <<<"doh 60 IN TXT over-https"
	accepted "push over DNS over HTTPS" publish $Z https://server.lab
	validated "it is served on port 53 at once" over-https TXT doh.$Z
	mkzone $Z 1 <<<"tcp 60 IN TXT over-tcp"
	accepted "push over TCP after the one over HTTPS" publish $Z "$T"
	validated "and served" over-tcp TXT tcp.$Z

	good=$(serial $Z)
	for kind in nochain nons; do
		prints "content that is no valid zone is refused ($kind)" "REFUSED ERR_INVALID_ZONE_CONTENT" sazulab badzone -zone $Z -zsk-key ${Z}zsk -target "$T" -kind $kind
	done
	prints "expired signatures are refused" "REFUSED ERR_EXPIRED_SIGNATURE" sazulab badzone -zone $Z -zsk-key ${Z}zsk -target "$T" -kind expired
	prints "a partial change is refused" "REFUSED ERR_FULL_ZONE_REQUIRED" sazulab badzone -zone $Z -zsk-key ${Z}zsk -target "$T" -kind partial
	sazuctl keygen -zone $Z -role zsk -out stranger-zsk >&2
	refused "content by an unregistered key is refused" "denied: REFUSED" sazuctl publish-zone -zone $Z -zsk-key stranger-zsk -zonefile ${Z}zone -target "$T"
	same "refused pushes changed nothing" "$good" "$(serial $Z)"
	validated "the zone still validates" over-tcp TXT tcp.$Z
}

large() {
	accepted "onboarding" onboard large.test. "$T"
	seq 1 2000 | sed 's/.*/host& 60 IN A 192.0.2.1/' | mkzone large.test. 1
	out=$(publish large.test. "$T" 2>&1); rc=$?
	printf '%s\n' "$out" >&2
	n=$(printf '%s' "$out" | grep -c 'Segment stored')
	if [ $rc = 0 ] && [ "$n" -ge 5 ]; then lt_ok "a zone of 2000 names goes out in segments" segments_count=$((n + 1))
	else lt_fail "a zone of 2000 names goes out in segments" got="exit $rc, $n stored: $(tail1 "$out")"; fi
	validated "its first name" "192\.0\.2\.1" A host1.large.test.
	validated "its last name" "192\.0\.2\.1" A host2000.large.test.
	validated "a name it doesn't have" "status: NXDOMAIN" A host2001.large.test.
}

automation() {
	# A systemd path unit pushes whenever the zone file changes.
	mkzone auto.test. 1 </dev/null
	accepted "onboarding" onboard auto.test. "$T"
	cat >/etc/systemd/system/sazu-push.service <<-UNIT
	[Service]
	Type=oneshot
	WorkingDirectory=$W
	ExecStart=/usr/local/bin/sazuctl publish-zone -zone auto.test. -zsk-key auto.test.zsk -zonefile auto.test.zone -target $T
	UNIT
	cat >/etc/systemd/system/sazu-push.path <<-UNIT
	[Path]
	PathChanged=$W/auto.test.zone
	UNIT
	systemctl daemon-reload && systemctl start sazu-push.path
	for i in 1 2 3; do
		echo "update$i 60 IN TXT edit-$i" >>auto.test.zone
		for _ in $(seq 40); do short TXT update$i.auto.test. | grep -q edit-$i && break; sleep 0.5; done
		validated "edit $i of the zone file is published by itself" "edit-$i" TXT update$i.auto.test.
	done
	systemctl stop sazu-push.path
}

keys() {
	refused "a ZSK can't change the contact" ERR_KEY_MANAGEMENT_REQUIRES_KSK sazuctl contact -zone $Z -key ${Z}zsk -address mailto:x@client.lab -target "$T"
	refused "a ZSK can't decommission" ERR_DECOMMISSION_REQUIRES_KSK sazuctl decommission-zone -zone $Z -ksk-key ${Z}zsk -yes -target "$T"
	refused "a stale version is refused" "version changed" sazuctl contact -zone $Z -key ${Z}ksk -address mailto:x@client.lab -zone-version 0 -target "$T"

	refused "the ZSK in use isn't retired" "-force" sazuctl retire-zsk -zone $Z -ksk-key ${Z}ksk -zsk-key ${Z}zsk -target "$T"
	rotate="sazuctl rotate-key -zone $Z -role zsk -key ${Z}ksk -current-zsk-key ${Z}zsk -new-zsk-key new-zsk -target $T"
	accepted "ZSK rotation, first run: the new key is added" $rotate
	same "both ZSKs are served" 3 "$(short DNSKEY $Z | wc -l)"
	validated "content by the old ZSK still validates" over-tcp TXT tcp.$Z
	accepted "publish with the new ZSK" sazuctl publish-zone -zone $Z -zsk-key new-zsk -zonefile ${Z}zone -target "$T"
	accepted "ZSK rotation, second run: the old key is retired" $rotate
	same "one ZSK is left" 2 "$(short DNSKEY $Z | wc -l)"
	validated "the zone validates after the rotation" over-tcp TXT tcp.$Z
	refused "the retired ZSK can't publish" "denied: REFUSED" publish $Z "$T"
	mv new-zsk ${Z}zsk

	before=$(key_sig_expiry $Z)
	accepted "publish again" publish $Z "$T"
	same "content pushes don't renew the DNSKEY signature" "$before" "$(key_sig_expiry $Z)"
	accepted "renew-keys" sazuctl renew-keys -zone $Z -ksk-key ${Z}ksk -validity 2160h -target "$T"
	after=$(key_sig_expiry $Z)
	if [ "$after" -gt "$before" ]; then lt_ok "renew-keys does"; else lt_fail "renew-keys does" expected="> $before" got="$after"; fi
	validated "the zone validates with the new signature" over-tcp TXT tcp.$Z
}

monitoring() {
	accepted "register a mail and a webhook contact" sazuctl contact -zone $Z -key ${Z}ksk -address mailto:owner@client.lab -address https://client.lab/hook -target "$T"
	same "the contact is never served" "" "$(short TXT _sazu-contact.$Z)"
	sleep 12 # two passes of the monitor, for its baseline

	accepted "a DNSKEY signature about to expire" sazuctl renew-keys -zone $Z -ksk-key ${Z}ksk -validity 24h -target "$T"
	alerted "is announced by mail" 40 0 "MAIL.*$Z signatures expire"
	alerted "and by webhook" 40 0 'WEBHOOK.*"recovered":false.*"expires"'
	accepted "renewing it" sazuctl renew-keys -zone $Z -ksk-key ${Z}ksk -target "$T"
	alerted "is announced, too" 40 0 "MAIL.*$Z signatures refreshed"

	parent -zone $Z -ns "$SERVER_IP"
	alerted "a DS that disappeared at the parent is announced" 60 0 "MAIL.*$Z.*no-ds-published"
	parent -zone $Z -ns "$SERVER_IP" -ksk ${Z}ksk
	alerted "and its return" 60 0 "MAIL.*$Z delegation check recovered"
}

rollover() {
	sazuctl keygen -zone $Z -role ksk -out new-ksk >&2
	roll="sazuctl rotate-key -zone $Z -role ksk -key ${Z}ksk -new-key new-ksk -target $T"
	refused "a rollover without a DS for the new KSK is refused" "not for this key" $roll
	parent -zone $Z -ns "$SERVER_IP" -ksk ${Z}ksk -ksk new-ksk
	accepted "a co-signed rollover applies at once" $roll
	validated "the zone validates with both DS records" over-tcp TXT tcp.$Z
	parent -zone $Z -ns "$SERVER_IP" -ksk new-ksk
	validated "and with only the new one" over-tcp TXT tcp.$Z
	refused "the old KSK can't change anything any more" "denied" sazuctl renew-keys -zone $Z -ksk-key ${Z}ksk -target "$T"
	mv new-ksk ${Z}ksk
	accepted "the ZSK still publishes" publish $Z "$T"

	# Someone with the registrar account, but not the KSK.
	n=$(seen "MAIL.*KSK rollover requested for $Z") c=$(seen "MAIL.*$Z KSK rollover no longer pending")
	sazuctl keygen -zone $Z -role ksk -out thief-ksk >&2
	parent -zone $Z -ns "$SERVER_IP" -ksk ${Z}ksk -ksk thief-ksk
	refused "a rollover without the old KSK is held" "pending" sazuctl rotate-key -zone $Z -role ksk -lost-old-key -new-key thief-ksk -target "$T"
	alerted "and announced to the owner" 40 "$n" "MAIL.*KSK rollover requested for $Z"
	accepted "the owner cancels it" sazuctl cancel-rollover -zone $Z -ksk-key ${Z}ksk -target "$T"
	alerted "which is announced" 40 "$c" "MAIL.*$Z KSK rollover no longer pending"
	validated "the zone is as before" over-tcp TXT tcp.$Z
	parent -zone $Z -ns "$SERVER_IP" -ksk ${Z}ksk

	# An owner who lost the KSK of another zone.
	sazuctl keygen -zone shop.co.test. -role ksk -out found-ksk >&2
	parent -zone shop.co.test. -ns "$SERVER_IP" -ksk found-ksk
	refused "a rollover after losing the KSK is held, too" "pending" sazuctl rotate-key -zone shop.co.test. -role ksk -lost-old-key -new-key found-ksk -target "$T"
	date +%s >pending-since

	mkzone $Z $(($(serial $Z) + 10)) <<<"tcp 60 IN TXT over-tcp"
	sazuctl publish-zone -zone $Z -zsk-key ${Z}zsk -zonefile ${Z}zone | grep -A1 'wire bytes' | tail -n 1 >captured.hex
	prints "a push to replay after the reboot" "^NOERROR$" sazulab send -target "$T" <captured.hex
}

# after a reboot of the server
persistence() {
	validated "content survives a reboot" over-tcp TXT tcp.$Z
	validated "a large zone does, too" "192\.0\.2\.1" A host2000.large.test.
	same "versions survive it" "$(cat version-before)" "$(version $Z)"
	prints "a replay from before the reboot is refused" "REFUSED ERR_STALE_SERIAL" sazulab send -target "$T" <captured.hex
	accepted "keys survive it: publish" publish $Z "$T"
	while [ $(($(date +%s) - $(cat pending-since))) -lt 63 ]; do sleep 1; done
	accepted "the pending rollover survives it and completes after the hold-down" sazuctl rotate-key -zone shop.co.test. -role ksk -lost-old-key -new-key found-ksk -target "$T"
	validated "the zone validates with the new KSK" "192\.0\.2\.10" A www.shop.co.test.
}

attacks() {
	accepted "onboarding at a server with a small quota" onboard strict.test. "$STRICT"
	prints "a stranger's rollovers over UDP are refused" "REFUSED ERR_TRANSPORT_NOT_ALLOWED" sazulab attack -zone strict.test. -target "$STRICT" -udp -n 6
	prints "and over TCP" "REFUSED ERR_UNKNOWN_SIGNER" sazulab attack -zone strict.test. -target "$STRICT" -n 6
	mkzone strict.test. 1 </dev/null
	accepted "the owner's quota is untouched by them" publish strict.test. "$STRICT"
	seq 1 1000 | sed 's/.*/host& 60 IN A 192.0.2.1/' | mkzone strict.test. 1
	refused "a zone above max_zone_size is refused" ERR_ZONE_TOO_LARGE publish strict.test. "$STRICT"
	mkzone strict.test. 1 </dev/null
	accepted "the owner's second push" publish strict.test. "$STRICT"
	refused "the third one is over the quota" ERR_QUOTA_EXCEEDED publish strict.test. "$STRICT"
	prints "too many messages from one address are refused" "REFUSED ERR_RATE_LIMITED" sazulab attack -zone strict.test. -target "$STRICT" -udp -n 30
}

decommission() {
	v=$(version shop.noglue.)
	refused "decommission needs -yes" "yes" sazuctl decommission-zone -zone shop.noglue. -ksk-key shop.noglue.ksk -target "$T"
	accepted "decommission" sazuctl decommission-zone -zone shop.noglue. -ksk-key shop.noglue.ksk -yes -target "$T"
	same "the zone is gone" REFUSED "$(status A www.shop.noglue.)"
	same "its version isn't" $((v + 1)) "$(version shop.noglue.)"
	accepted "it can be onboarded again" sazuctl publish-trust -zone shop.noglue. -key shop.noglue.ksk -zsk-key shop.noglue.zsk -target "$T"
	accepted "and published" publish shop.noglue. "$T"
	validated "and validates" "192\.0\.2\.10" A www.shop.noglue.
	same "the other zones are unaffected" NOERROR "$(status A www.$Z)"
}

"$1"
lt_done
