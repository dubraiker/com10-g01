DEST="/srv/respaldo"
FECHA=$(TZ=America/Bogota date +%Y%m%d_%H%M%S)
ARCHIVO="$DEST/datos_com10-g01_${FECHA}.tar.gz"
mkdir -p "$DEST"
tar --acls --xattrs -czpf "$ARCHIVO" /srv/datos 2>/dev/null
ls -1t "$DEST"/datos_com10-g01_*.tar.gz 2>/dev/null | tail -n +5 | xargs -r rm -f
echo "Respaldo completado: $ARCHIVO"
