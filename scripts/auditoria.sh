LOG="/var/log/auditoria.log"
{
echo "===== $(TZ=America/Bogota date) $(hostname) ====="
echo "1. Archivos con permisos SUID en /usr y /srv:"
find /usr /srv -xdev -type f -perm -4000 2>/dev/null | wc -l
find /usr /srv -xdev -type f -perm -4000 2>/dev/null
echo "2. Archivos modificables por otros (o+w) en /srv/datos:"
find /srv/datos -xdev -type f -perm -0002 2>/dev/null | wc -l
find /srv/datos -xdev -type f -perm -0002 2>/dev/null
echo "3. Archivos sin propietario o grupo valido en /srv:"
find /srv -xdev \( -nouser -o -nogroup \) 2>/dev/null | wc -l
echo "4. Cuentas con UID 0 distintas de root:"
awk -F: '($3 == 0 && $1 != "root") {print $1}' /etc/passwd | wc -l
} >> "$LOG"
