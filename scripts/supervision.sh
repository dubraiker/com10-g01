echo "=== SUPERVISION $(hostname) - $(TZ=America/Bogota date) ==="
echo "[CPU y Carga] $(uptime)"
echo "[Memoria RAM]"
free -h | awk 'NR==1 || NR==2 {print}'
echo "[Almacenamiento / y /srv]"
df -hT / /srv/datos /srv/respaldo 2>/dev/null | uniq
echo "[Servicios Criticos] ssh: $(systemctl is-active ssh)"
