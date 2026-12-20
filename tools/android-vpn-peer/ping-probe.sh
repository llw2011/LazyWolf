#!/system/bin/sh
# Fixed, synthetic destination only. Run through /system/bin/sh as shell UID.
LC_ALL=C /system/bin/ping -c 3 -W 2 10.66.67.1 2>&1
ping_status=$?
printf '\nLAZYWOLF_PING_EXIT=%s\n' "$ping_status"
exit "$ping_status"
