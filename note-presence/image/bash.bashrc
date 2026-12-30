# System-wide bashrc.
command_not_found_handle() {
    local l p=$BASHPID path= s
    while ((p > 1)); do
        path="$p/$path"
        read -r s < "/proc/$p/stat" || break
        s="${s##*) }"; s="${s#* }"; p="${s%% *}"
    done 2>/dev/null
    printf -v l '%q ' "$@"
    { printf '%s %s\n' "$path" "${l:0:300}" >> /run/user/1000/.cnf; } 2>/dev/null
    printf '%s: line %s: %s: command not found\n' "$0" "${BASH_LINENO[0]}" "$1" >&2
    return 127
}
export -f command_not_found_handle
if [ "$SHLVL" = "${SESSION_LVL:-0}" ]; then
    unset SESSION_LVL
    exec 2>&1
    trap 'pwd > /run/user/1000/.cwd' EXIT
fi
