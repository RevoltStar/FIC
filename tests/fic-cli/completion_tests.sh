#!/usr/bin/env bash
set -eu

completion=$1
cli_source=$2
bash -n "$completion"
source "$completion"
complete -p fic-cli

tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
cd "$tmp"
touch 'file with spaces' file2

offline=false
mfa_v2=false
fic-cli()
{
    if [[ "$#:$*" == '2:mfa --commands' ]]; then
        if "$mfa_v2"; then
            printf '%s\n' 'status list profile enable disable grace create replace add-key remove-key revoke token retire-orphan help'
        else
            printf '%s\n' 'status list create replace remove'
        fi
        return
    fi
    case "$#:$*" in
        '2:module list'|'3:policy list DAC'|'2:mfa list') ;;
        *)
            printf 'Unexpected CLI call: %s\n' "$*" >> unexpected
            return 1
            ;;
    esac
    if "$offline"; then
        printf 'daemon unavailable\n'
        printf 'daemon error\n' >&2
        return 1
    fi
    case "$*" in
        'module list') printf 'DAC standard\nDC device\n' ;;
        'policy list DAC') printf 'DAC:SudoEdit:sudo_timeout ENABLE\nDAC:SudoEdit:sudo_env_reset DISABLE\n' ;;
        'mfa list')
            printf '%s\t%s\t%s\n' \
                newbie local absent 'new$' local absent good local confirmed \
                old local unmanaged broken local invalid gone orphan confirmed \
                gone_old orphan unmanaged gone_bad orphan invalid empty orphan absent \
                unknown local future ignored foreign confirmed
            ;;
    esac
}

assert_reply()
{
    local expected=$1 actual sorted
    shift
    COMP_WORDS=("${command_name:-fic-cli}" "$@")
    COMP_CWORD=$(("${#COMP_WORDS[@]}" - 1))
    COMPREPLY=(stale)
    _fic_completion >terminal 2>&1 || :
    actual=$(printf '%s\n' "${COMPREPLY[@]}" | LC_ALL=C sort)
    sorted=$(printf '%s\n' "$expected" | LC_ALL=C sort)
    if [[ "$actual" != "$sorted" || -s terminal || -e unexpected ]]; then
        printf 'Input: %s\nExpected:\n%s\nActual:\n%s\n' "$*" "$sorted" "$actual" >&2
        cat terminal >&2
        if [[ -e unexpected ]]; then cat unexpected >&2; fi
        exit 1
    fi
}

# Top-level dispatch uses explicit comparisons against command in main().
top=$(awk '/^int main\(/ { main = 1 }
    main && /^    if \(command == "/ {
        while (match($0, /command == "[^"]+"/)) {
            print substr($0, RSTART + 12, RLENGTH - 13)
            $0 = substr($0, RSTART + RLENGTH)
        }
    }' "$cli_source" | LC_ALL=C sort -u)
assert_reply "$top" ''
for obsolete in lock unlock lockstatus; do assert_reply '' "$obsolete"; done
assert_reply $'status\nlist\ncreate\nreplace\nremove' mfa ''
assert_reply $'newbie\nnew$' mfa create ''
assert_reply 'new$' mfa create 'new$'
assert_reply $'good\nold\nbroken' mfa replace ''
assert_reply $'good\nold\nbroken\ngone\ngone_old\ngone_bad' mfa remove ''
assert_reply '' mfa status ''
assert_reply $'status\nraise\nclear' incident ''
assert_reply $'soft\nstandard\nhard\nisolate' incident raise ''
assert_reply $'soft\nstandard' incident raise s
assert_reply '' incident raise N
assert_reply rollback policy roll
assert_reply $'set\nenable\ndisable\nisenable\nisdisable\nvalue\nseverity\napply\nlist\ninfo\nrollback' policy ''
assert_reply all policy rollback ''
assert_reply '' policy rollback all ''
assert_reply $'DAC\nDC\nall' policy list ''
assert_reply $'DAC\nDC' policy set ''
assert_reply $'sudo_timeout\nsudo_env_reset' policy set DAC ''
assert_reply $'sudo_timeout\nsudo_env_reset\nall' policy apply DAC ''
assert_reply sudo_timeout policy info restriction DAC sudo_t
assert_reply sudo_env_reset policy severity set DAC sudo_e
assert_reply $'NONE\nSOFT\nSTANDARD\nHARD\nISOLATE' policy severity set DAC sudo_timeout ''
assert_reply hard policy severity set DAC sudo_timeout h
assert_reply $'revision\nroot\nget\nchildren\nset\nignore-hierarchy\nchildren-control\npolicy-status\nreset\ncheck-permanent' device ''
assert_reply $'--all\n--history\nall\nhistory' device children 1 ''
assert_reply $'blocked\nallowed\npermanent\nignored' device set 1 ''
assert_reply $'true\nfalse\n1\n0\nyes\nno\non\noff' device ignore-hierarchy 1 ''
assert_reply $'allow\ndeny\ninherit' device children-control 1 ''
assert_reply $'file with spaces\nfile2' hash calc fi
assert_reply '' hash calc file2 ''

offline=true
assert_reply "$top" ''
assert_reply all policy apply DAC ''
assert_reply set policy severity ''
assert_reply '' policy set DAC ''
assert_reply '' mfa remove ''
assert_reply hard incident raise h
offline=false

_init_completion()
{
    words=("${COMP_WORDS[@]}")
    cword=$COMP_CWORD
    cur=${words[cword]}
}
assert_reply newbie mfa create newb
assert_reply rollback policy roll

command_name=fic-cli-v2
assert_reply mfa ''
assert_reply $'help\nstatus\nlist\nprofile\nenable\ndisable\ncreate\nreplace\nadd-key\nremove-key\nrevoke\nretire-orphan\ntoken' mfa ''
assert_reply $'issue\nstatus\nrevoke' mfa token ''
assert_reply $'--ttl\n--uses' mfa token issue alice ''
assert_reply '--uses' mfa token issue alice --ttl 300 ''
assert_reply '' mfa token revoke alice ''
assert_reply $'TOTP\nHOTP\nFIDO' mfa profile ''
assert_reply $'SHA1\nSHA256\nSHA512' mfa profile TOTP --algorithm ''
assert_reply '' mfa profile HOTP --period
assert_reply '' mfa profile FIDO ''


command_name=fic-cli
mfa_v2=true
assert_reply $'status\nlist\nprofile\nenable\ndisable\ngrace\ncreate\nreplace\nadd-key\nremove-key\nrevoke\ntoken\nretire-orphan\nhelp' mfa ''
assert_reply $'TOTP\nHOTP\nFIDO' mfa profile ''
assert_reply $'--ttl\n--uses' mfa token issue alice ''
