# LastVN dashboard only for a local interactive root login, never SSH/SFTP.
case "$-" in
  *i*)
    if [ "$(id -u)" = 0 ] && [ -z "${SSH_CONNECTION-}${SSH_TTY-}" ] &&
       [ -t 0 ] && [ -t 1 ] && [ "$(tty)" = /dev/tty1 ] &&
       [ -x /usr/local/sbin/lastvn-panel ]; then
        /usr/local/sbin/lastvn-panel || printf '%s\n' 'LastVN panel exited. Type lastvn-panel to retry.'
    fi
    ;;
esac
