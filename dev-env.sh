# Sourced on the dev machine, from the repository root: sets LAB_HOST (ssh
# destination of the lab host) and LAB_SUDO (how to run a command as root there,
# default sudo). The environment wins; otherwise lab.local.env (untracked,
# KEY=value lines; see lab.env.example).
if [ -f lab.local.env ]; then
	while IFS='=' read -r _k _v; do
		case $_k in
		LAB_HOST) [ -n "${LAB_HOST-}" ] || LAB_HOST=$_v ;;
		LAB_SUDO) [ -n "${LAB_SUDO-}" ] || LAB_SUDO=$_v ;;
		esac
	done < lab.local.env
	unset _k _v
fi
: "${LAB_HOST:?LAB_HOST not set (environment or lab.local.env)}"
LAB_SUDO=${LAB_SUDO:-sudo}
