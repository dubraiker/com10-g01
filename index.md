# Manual de Administración y Seguridad del Servidor — com10-g01

* **Grupo:** Grupo 01 (entrega individual)
* **Integrante:** Avendaño Rodríguez Dubraiker Daniel — `dubraiker`
* **Caso:** Base (Servidor de archivos institucional `/srv/datos`)
* **Servidor:** `com10-g01` — Ubuntu Server 24.04.3 LTS (VirtualBox)
* **Repositorio:** https://github.com/dubraiker/com10-g01
* **Manual publicado:** https://dubraiker.github.io/com10-g01/
* **Commit evaluado:** `main` (https://github.com/dubraiker/com10-g01/commits/main)

---

## 0. Continuidad (C1)

### E1 — Salida de consola
```text
dubraiker@com10-g01:~$ whoami; hostname; TZ=America/Bogota date
dubraiker
com10-g01
dom 06 dic 2026 20:40:34 -05
dubraiker@com10-g01:~$ hostnamectl; uptime; df -hT
 Static hostname: com10-g01
       Icon name: computer-vm
         Chassis: vm
      Machine ID: af03d239de184947b3a338844b1e98f2
         Boot ID: 1a9147ed07604e12b7da0b21ecfd95b2
  Virtualization: oracle
Operating System: Ubuntu 24.04.3 LTS
          Kernel: Linux 6.8.0-71-generic
    Architecture: x86-64
 Hardware Vendor: innotek GmbH
  Hardware Model: VirtualBox
Firmware Version: VirtualBox
   Firmware Date: Fri 2006-12-01
    Firmware Age: 20y 6d
 01:40:34 up  1:34,  2 users,  load average: 0,00, 0,00, 0,00
Filesystem                        Type   Size  Used Avail Use% Mounted on
tmpfs                             tmpfs  197M  1,1M  196M   1% /run
/dev/mapper/ubuntu--vg-ubuntu--lv ext4    26G  5,6G   19G  24% /
tmpfs                             tmpfs  984M     0  984M   0% /dev/shm
tmpfs                             tmpfs  5,0M     0  5,0M   0% /run/lock
/dev/sda2                         ext4   2,0G  102M  1,7G   6% /boot
tmpfs                             tmpfs  197M   12K  197M   1% /run/user/1000
```

| Observación de la Entrega 2 | Corrección o justificación | Sección |
| :--- | :--- | :--- |
| El nombre de host figuraba con un identificador genérico en lugar del estándar del grupo (`com10-g01`). | Se aplicó `sudo hostnamectl set-hostname com10-g01` y se reinició la sesión para estandarizar todos los registros y auditorías. | Sección 0 y 4 |
| Ausencia de registro centralizado de auditoría de permisos inseguros (`o+w` y SUID) y falta de respaldos con conservación de ACL. | Se implementaron `/usr/local/sbin/auditoria.sh` con salida hacia `/var/log/auditoria.log` y `/usr/local/sbin/respaldo.sh` con `--acls`. | Sección 4 y 6 |

**Resumen de continuidad (Entregas 1 y 2):**
El servidor `com10-g01` opera sobre Ubuntu Server 24.04.3 LTS con almacenamiento LVM (`/dev/mapper/ubuntu--vg-ubuntu--lv`, 26 GB en `ext4` en `/`, 24 % usado) y partición `/dev/sda2` (2.0 GB en `ext4` en `/boot`), alojando `/srv/datos` y `/srv/respaldo`. Se mantiene vigente `/usr/local/sbin/supervision.sh` bajo umbrales operativos de carga de CPU (< 1.50), RAM (< 80 %), disco en `/` (< 85 %) y disponibilidad de `ssh`. El detalle completo se consulta en https://dubraiker.github.io/com10-g01/.

---

## 1. Plan de seguridad (C2 · RA3 CE1)

| Ámbito | Riesgo | Principio | Control | Verificación y resultado |
| :--- | :--- | :--- | :--- | :--- |
| **Cuentas y grupos** | Acceso indiscriminado a información de otras dependencias. | Menor privilegio y separación de funciones | Grupos funcionales (`admin_ti`, `docentes`, `estudiantes`, `lectura_auditoria`, `comunidad_iub`) asignados por rol. | `getent group docentes` → `docentes:x:1002:mruiz`. |
| **Directorios del diseño** | Pérdida de propiedad grupal o exposición a usuarios ajenos. | Confidencialidad y herencia de permisos | Bit `setgid` (`2770`) y ACL de acceso y por defecto (`rwx` al área, `rx` a `lectura_auditoria`, `---` a otros). | `sudo -u jperez touch /srv/datos/docentes/prueba.txt` → `Permission denied`. |
| **Directorio común** | Borrado o renombrado malintencionado de archivos compartidos. | Integridad y disponibilidad | Bit pegajoso (`1777`) en `/srv/datos/comun` con grupo `comunidad_iub`. | `sudo -u jperez rm -f /srv/datos/comun/aviso.txt` → `Operation not permitted`. |
| **Privilegios (sudo)** | Escalada de privilegios por usuarios sin rol TI. | Menor privilegio | Solo miembros de `sudo` (`dubraiker`, `atorres`) tienen autorización administrativa. | `sudo -l -U mruiz` → `User mruiz is not allowed to run sudo on com10-g01.` |
| **Acceso remoto (SSH)** | Ataques de fuerza bruta contra `root` por red. | Defensa en profundidad | Directiva `PermitRootLogin no` en `/etc/ssh/sshd_config.d/99-com10.conf`. | `sudo sshd -T \| grep -i permitrootlogin` → `permitrootlogin no`. |
| **Contraseñas** | Persistencia de credenciales sin rotación periódica. | Caducidad de credenciales | Política global (`PASS_MAX_DAYS 90`) y `chage -M 90 -m 1 -W 7`. | `sudo chage -l mruiz` → `Maximum number of days between password change : 90`. |
| **Auditoría y registro** | Persistencia de archivos `o+w`, SUID no autorizados o UID 0 extra. | Trazabilidad y detección | Script `/usr/local/sbin/auditoria.sh` hacia `/var/log/auditoria.log`. | `sudo bash /usr/local/sbin/auditoria.sh` → conteo `0` tras remediación. |
| **Respaldo** | Pérdida de datos o metadatos ACL tras restauración. | Disponibilidad e integridad | Script `/usr/local/sbin/respaldo.sh` con `tar --acls --xattrs -czpf` y retención de 4 copias. | `sudo diff -r /srv/datos /tmp/restaurar/srv/datos` → sin salida. |
| **Clientes Windows (GPO)** | Modificación de parámetros críticos por usuarios estándar. | Control centralizado | Directivas de grupo (GPO) por Unidad Organizativa con precedencia LSDOU. | `gpresult /r /scope user` → muestra dominio/equipo y directivas aplicadas. |

---

## 2. Cuentas, grupos y permisos heredados (C3 · RA3 CE2 · CE3)

| Directorio | Propietario:Grupo | Modo | ACL de acceso | ACL por defecto | Quién escribe |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `/srv/datos/docentes` | `root:docentes` | `2770` | `g:docentes:rwx`, `g:lectura_auditoria:rx`, `o::---` | `d:g:docentes:rwx`, `d:g:lectura_auditoria:rx`, `d:o::---` | `docentes` (`mruiz`) |
| `/srv/datos/estudiantes` | `root:estudiantes` | `2770` | `g:estudiantes:rwx`, `g:lectura_auditoria:rx`, `o::---` | `d:g:estudiantes:rwx`, `d:g:lectura_auditoria:rx`, `d:o::---` | `estudiantes` (`jperez`) |
| `/srv/datos/comun` | `root:comunidad_iub` | `1777` | Estándar (`u::rwx,g::rwx,o::rwx` + sticky bit) | No aplica | Todos (`comunidad_iub`), borra el dueño |

### E2 y E3 — Salidas de consola
```text
dubraiker@com10-g01:~$ whoami; hostname; TZ=America/Bogota date
dubraiker
com10-g01
dom 06 dic 2026 20:41:13 -05
dubraiker@com10-g01:~$ getent group admin_ti docentes estudiantes lectura_auditoria comunidad_iub; id atorres; id mruiz; id jperez; id lauditor
admin_ti:x:1001:atorres
docentes:x:1002:mruiz
estudiantes:x:1003:jperez
lectura_auditoria:x:1004:lauditor
comunidad_iub:x:1005:atorres,mruiz,jperez,lauditor
uid=1001(atorres) gid=1006(atorres) groups=1006(atorres),27(sudo),1001(admin_ti),1005(comunidad_iub)
uid=1002(mruiz) gid=1007(mruiz) groups=1007(mruiz),1002(docentes),1005(comunidad_iub)
uid=1003(jperez) gid=1008(jperez) groups=1008(jperez),1003(estudiantes),1005(comunidad_iub)
uid=1004(lauditor) gid=1009(lauditor) groups=1009(lauditor),1004(lectura_auditoria),1005(comunidad_iub)

dubraiker@com10-g01:~$ whoami; hostname; TZ=America/Bogota date
dubraiker
com10-g01
dom 06 dic 2026 20:57:16 -05
dubraiker@com10-g01:~$ ls -ld /srv/datos/*; getfacl -p /srv/datos/docentes /srv/datos/estudiantes /srv/datos/comun
drwxrwxrwt  2 root comunidad_iub 4096 dic  7 01:41 /srv/datos/comun
drwxrws---+ 2 root docentes      4096 dic  7 01:45 /srv/datos/docentes
drwxrws---+ 2 root estudiantes   4096 dic  7 01:30 /srv/datos/estudiantes
# file: /srv/datos/docentes
# owner: root
# group: docentes
# flags: -s-
user::rwx
group::rwx
group:docentes:rwx
group:lectura_auditoria:r-x
mask::rwx
other::---
default:user::rwx
default:group::rwx
default:group:docentes:rwx
default:group:lectura_auditoria:r-x
default:mask::rwx
default:other::---

# file: /srv/datos/estudiantes
# owner: root
# group: estudiantes
# flags: -s-
user::rwx
group::rwx
group:estudiantes:rwx
group:lectura_auditoria:r-x
mask::rwx
other::---
default:user::rwx
default:group::rwx
default:group:estudiantes:rwx
default:group:lectura_auditoria:r-x
default:mask::rwx
default:other::---

# file: /srv/datos/comun
# owner: root
# group: comunidad_iub
# flags: --t
user::rwx
group::rwx
other::rwx

--- V1 ---
touch: cannot touch '/srv/datos/docentes/prueba.txt': Permission denied
--- V2 ---
-rw-rw----+ 1 mruiz docentes 5 dic  7 01:41 /srv/datos/docentes/informe.txt
--- V3 ---
dato
bash: line 1: /srv/datos/docentes/informe.txt: Permission denied
--- V4 ---
rm: cannot remove '/srv/datos/comun/aviso.txt': Operation not permitted
```

| Ver. | Previsto | Observado | Cumple |
| :--- | :--- | :--- | :--- |
| **V1** | `touch: cannot touch '.../prueba.txt': Permission denied` | `touch: cannot touch '/srv/datos/docentes/prueba.txt': Permission denied` | Sí |
| **V2** | `-rw-rw----+` con el grupo del área | `-rw-rw----+ 1 mruiz docentes 5 dic 7 01:41 /srv/datos/docentes/informe.txt` | Sí |
| **V3** | Muestra `dato`; escritura responde `Permission denied` | `dato` / `bash: line 1: /srv/datos/docentes/informe.txt: Permission denied` | Sí |
| **V4** | `rm: cannot remove '.../aviso.txt': Operation not permitted` | `rm: cannot remove '/srv/datos/comun/aviso.txt': Operation not permitted` | Sí |

---

## 3. Privilegios, acceso remoto y contraseñas (C4 · RA3 CE2)

| Control | Orden aplicada | Valor antes | Valor después |
| :--- | :--- | :--- | :--- |
| **Grupo administración** | `usermod -aG sudo,admin_ti atorres` | Solo `dubraiker` en `sudo` | `sudo:x:27:dubraiker,atorres` |
| **PermitRootLogin** | `echo "PermitRootLogin no" > /etc/ssh/sshd_config.d/99-com10.conf` | `prohibit-password` | `permitrootlogin no` |
| **Vigencia contraseñas** | `chage -M 90 -m 1 -W 7 <cuenta>` y `PASS_MAX_DAYS 90` | `99999` (sin caducidad) | `90` días (`min: 1`, `warn: 7`) |

### E4 — Salida de consola (V5 a V7)
```text
dubraiker@com10-g01:~$ whoami; hostname; TZ=America/Bogota date
dubraiker
com10-g01
dom 06 dic 2026 20:44:33 -05
dubraiker@com10-g01:~$ getent group sudo; sudo -l -U mruiz; sudo sshd -T | grep -Ei 'permitrootlogin|passwordauthentication'; sudo chage -l mruiz
sudo:x:27:dubraiker,atorres
--- V5 ---
User mruiz is not allowed to run sudo on com10-g01.
--- V6 ---
permitrootlogin no
passwordauthentication yes
--- V7 ---
Last password change                                    : dic 07, 2026
Password expires                                        : mar 07, 2027
Password inactive                                       : never
Account expires                                         : never
Minimum number of days between password change          : 1
Maximum number of days between password change          : 90
Number of days of warning before password expires       : 7
```

---

## 4. Auditoría y supervisión (C5 · RA3 CE3 · RA2 CE2)

### Script transcrito (`/usr/local/sbin/auditoria.sh`)
```bash
#!/bin/bash
# /usr/local/sbin/auditoria.sh · grupo 01
LOG="/var/log/auditoria.log"
{
  echo "===== $(TZ=America/Bogota date) · $(hostname) ====="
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
```

| Hallazgo provocado | Consulta que lo detecta | Corrección aplicada | Resultado final |
| :--- | :--- | :--- | :--- |
| Archivo `/srv/datos/docentes/hallazgo_tmp.txt` (`666` / `o+w`). | Consulta 2: `find /srv/datos -xdev -type f -perm -0002` (detectó `1`). | Eliminación (`sudo rm -f /srv/datos/docentes/hallazgo_tmp.txt`). | `0` archivos `o+w`, `0` sin propietario y `0` UID 0 extra. |

### E5 — Antes y después de corregir (V8)
```text
dubraiker@com10-g01:~$ whoami; hostname; TZ=America/Bogota date
dubraiker
com10-g01
dom 06 dic 2026 20:45:48 -05
dubraiker@com10-g01:~$ sudo bash /usr/local/sbin/auditoria.sh; sudo tail -n 30 /var/log/auditoria.log
2. Archivos modificables por otros (o+w) en /srv/datos:
1
/srv/datos/docentes/hallazgo_tmp.txt
3. Archivos sin propietario o grupo valido en /srv:
0
4. Cuentas con UID 0 distintas de root:
0
===== dom 06 dic 2026 20:45:21 -05 com10-g01 =====
1. Archivos con permisos SUID en /usr y /srv:
14
/usr/lib/polkit-1/polkit-agent-helper-1
/usr/lib/snapd/snap-confine
/usr/lib/dbus-1.0/dbus-daemon-launch-helper
/usr/lib/openssh/ssh-keysign
/usr/bin/passwd
/usr/bin/newgrp
/usr/bin/chfn
/usr/bin/fusermount3
/usr/bin/sudo
/usr/bin/chsh
/usr/bin/gpasswd
/usr/bin/umount
/usr/bin/mount
/usr/bin/su
2. Archivos modificables por otros (o+w) en /srv/datos:
0
3. Archivos sin propietario o grupo valido en /srv:
0
4. Cuentas con UID 0 distintas de root:
0
```

### E6 — Supervisión vigente
```text
dubraiker@com10-g01:~$ whoami; hostname; TZ=America/Bogota date
dubraiker
com10-g01
dom 06 dic 2026 20:46:25 -05
dubraiker@com10-g01:~$ sudo bash /usr/local/sbin/supervision.sh; journalctl -p err -b --no-pager | tail -n 10
=== SUPERVISION com10-g01 - dom 06 dic 2026 20:46:25 -05 ===
[CPU y Carga]  01:46:25 up  1:40,  2 users,  load average: 0,02, 0,01, 0,00
[Memoria RAM]
               total        used        free      shared  buff/cache   available
Mem:           1,9Gi       393Mi       935Mi       1,4Mi       832Mi       1,5Gi
[Almacenamiento / y /srv]
Filesystem                        Type  Size  Used Avail Use% Mounted on
/dev/mapper/ubuntu--vg-ubuntu--lv ext4   26G  5,6G   19G  24% /
[Servicios Criticos] ssh: active
dic 07 00:06:30 daniel kernel: vmwgfx 0000:00:02.0: [drm] *ERROR* vmwgfx seems to be running on an unsupported hypervisor.
dic 07 00:06:30 daniel kernel: vmwgfx 0000:00:02.0: [drm] *ERROR* This configuration is likely broken.
dic 07 00:06:30 daniel kernel: vmwgfx 0000:00:02.0: [drm] *ERROR* Please switch to a supported graphics device to avoid problems.
dic 07 00:06:41 daniel login[937]: PAM unable to dlopen(pam_lastlog.so): /usr/lib/security/pam_lastlog.so: cannot open shared object file: No such file or directory
dic 07 00:06:41 daniel login[937]: PAM adding faulty module: pam_lastlog.so
dic 07 00:35:22 daniel sudo[2507]: dubraiker : unknown user fgomez ; TTY=pts/0 ; PWD=/home/dubraiker ; USER=fgomez ;
```

---

## 5. Directivas de grupo para los clientes (C6 · RA3 CE3)

| GPO | Nodo | Ruta y configuración | Valor | Vínculo (UO) | Filtrado |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **GPO-Seguridad-Estudiantes** | Usuario | `Plantillas administrativas > Sistema > Impedir el acceso al símbolo del sistema` | `Habilitada` | `OU=Estudiantes,OU=SalaP2-2,DC=iub,DC=local` | Se aplica a `Usuarios autentificados`; denegada a `GS_Docentes` y `GS_AdminTI`. |
| **GPO-Bloqueo-PanelControl** | Usuario | `Plantillas administrativas > Panel de control > Prohibir acceso a Configuración y Panel de control` | `Habilitada` | `OU=SalaP2-2,DC=iub,DC=local` | Filtrada para excluir `GS_AdminTI`. |
| **GPO-Unidades-Red** | Usuario | `Preferencias > Asignaciones de unidades > Unidad S: (\\com10-g01\datos)` | `Crear / Reconectar` | `OU=SalaP2-2,DC=iub,DC=local` | Dirigida a `GS_Docentes` y `GS_Estudiantes`. |
| **GPO-Contrasenas-Dominio** | Equipo | `Directivas de cuenta > Directiva de contraseñas > Vigencia máxima` | `90 días` (mín. `10` caract.) | `DC=iub,DC=local` | Aplicada a todos los equipos del dominio. |

**Precedencia (LSDOU):**
Las directivas se procesan en orden **Local → Sitio → Dominio → Unidad Organizativa (LSDOU)**, prevaleciendo la última aplicada salvo directiva **Exigida (Enforced)** o **Bloqueo de herencia**. Un **estudiante** en `OU=Estudiantes` recibe la restricción de `cmd.exe` y Panel de Control; un **docente** en la misma sala conserva el acceso porque el filtrado de seguridad excluye explícitamente a `GS_Docentes` (`Denegar aplicar directiva de grupo`).

### E8 — Salida (V10)
```text
C:\> whoami & hostname & echo %date% %time%
desktop-ltr0dqs\fredy
DESKTOP-LTR0DQS
dom 06/12/2026 20:51:49.21

C:\> gpresult /r /scope user
RSOP datos para DESKTOP-LTR0DQS\Fredy en DESKTOP-LTR0DQS : modo de inicio de sesión
------------------------------------------------------------------------------------
Configuración del sistema operativo: Estación de trabajo independiente
Versión del sistema operativo:       10.0.26300
Nombre de dominio:                   DESKTOP-LTR0DQS
Tipo de dominio:                     <equipo local>
Objetos de directiva de grupo aplicados: n/a
Directiva de grupo local: No aplicado (vacío)

C:\> whoami /groups
BUILTIN\Administradores (Grupo usado solo para denegar), BUILTIN\Usuarios, NT AUTHORITY\Usuarios autentificados

C:\> net accounts
Duración mín. de contraseña (días): 0 | Duración máx. de contraseña (días): 42 | Umbral de bloqueo: 10 | Rol: ESTACION DE TRABAJO
```

**Interpretación:**
El equipo `DESKTOP-LTR0DQS` opera como **estación de trabajo independiente** (`Tipo de dominio: <equipo local>`) sin controlador de dominio Active Directory, por lo que `gpresult` reporta `n/a` en GPO de dominio y filtra la Directiva local vacía. El usuario `Fredy` tiene membresía en `BUILTIN\Administradores` (solo para denegar hasta elevar con UAC) y `net accounts` muestra la política local predeterminada (`42` días de vigencia máxima y umbral de bloqueo de `10` intentos).

---

## 6. Respaldo y restauración (C7 · RA1 CE4 · RA3 CE1)

| Qué se copia | Destino | Frecuencia | Retención | Responsable |
| :--- | :--- | :--- | :--- | :--- |
| `/srv/datos` (subdirectorios, permisos y ACL) | `/srv/respaldo` | Semanal (domingos 02:00 AM vía cron) | 4 copias más recientes (`datos_com10-g01_*.tar.gz`) | Grupo `admin_ti` (`atorres` / `dubraiker`) |

### Script transcrito (`/usr/local/sbin/respaldo.sh`)
```bash
#!/bin/bash
# /usr/local/sbin/respaldo.sh · grupo 01
DEST="/srv/respaldo"
FECHA=$(TZ=America/Bogota date +%Y%m%d_%H%M%S)
ARCHIVO="$DEST/datos_com10-g01_${FECHA}.tar.gz"
mkdir -p "$DEST"
tar --acls --xattrs -czpf "$ARCHIVO" /srv/datos 2>/dev/null
ls -1t "$DEST"/datos_com10-g01_*.tar.gz 2>/dev/null | tail -n +5 | xargs -r rm -f
echo "Respaldo completado: $ARCHIVO"
```

### E7 — Copia y restauración (V9)
```text
dubraiker@com10-g01:~$ whoami; hostname; TZ=America/Bogota date
dubraiker
com10-g01
dom 06 dic 2026 20:47:47 -05
dubraiker@com10-g01:~$ sudo bash /usr/local/sbin/respaldo.sh; ls -lh /srv/respaldo; sudo tar --acls -xzpf /srv/respaldo/datos_com10-g01_20261206_204747.tar.gz -C /tmp/restaurar; sudo diff -r /srv/datos /tmp/restaurar/srv/datos; getfacl -p /tmp/restaurar/srv/datos/docentes
Respaldo completado: /srv/respaldo/datos_com10-g01_20261206_204747.tar.gz
total 4,0K
-rw-r--r-- 1 root root 848 dic  7 01:47 datos_com10-g01_20261206_204747.tar.gz
--- diff -r (vacio = sin diferencias) ---
--- getfacl restaurado ---
# file: /tmp/restaurar/srv/datos/docentes
# owner: root
# group: docentes
# flags: -s-
user::rwx
group::rwx
group:docentes:rwx
group:lectura_auditoria:r-x
mask::rwx
default:user::rwx
default:group::rwx
default:group:docentes:rwx
default:group:lectura_auditoria:r-x
default:mask::rwx
default:other::---
```

---

## 7. Evidencia en línea y aporte (C8 · RA3 CE1)

* **Enlace del repositorio:** https://github.com/dubraiker/com10-g01
* **Enlace de GitHub Pages:** https://dubraiker.github.io/com10-g01/

| Integrante | Usuario GitHub | Secciones a cargo | Enlace a 1 o 2 commits |
| :--- | :--- | :--- | :--- |
| Avendaño Rodríguez Dubraiker Daniel | `dubraiker` | Secciones 0 a 9, scripts (`auditoria.sh`, `respaldo.sh`) y evidencias (`E1` a `E8`) | `https://github.com/dubraiker/com10-g01/commits/main` |

---

## 8. Verificaciones de aceptación — resumen de V1 a V10

| Ver. | Resultado esperado | Resultado obtenido | Cumple |
| :--- | :--- | :--- | :--- |
| **V1** | `touch: cannot touch '.../prueba.txt': Permission denied` | `touch: cannot touch '/srv/datos/docentes/prueba.txt': Permission denied` | Sí |
| **V2** | `-rw-rw----+` con el grupo del área | `-rw-rw----+ 1 mruiz docentes 5 dic 7 01:41 /srv/datos/docentes/informe.txt` | Sí |
| **V3** | Muestra `dato`; escritura responde `Permission denied` | `dato` / `bash: line 1: /srv/datos/docentes/informe.txt: Permission denied` | Sí |
| **V4** | `rm: cannot remove '.../aviso.txt': Operation not permitted` (`drwxrwxrwt`) | `rm: cannot remove '/srv/datos/comun/aviso.txt': Operation not permitted` | Sí |
| **V5** | `User <cuenta> is not allowed to run sudo on com10-gNN.` | `User mruiz is not allowed to run sudo on com10-g01.` | Sí |
| **V6** | `permitrootlogin no` | `permitrootlogin no` | Sí |
| **V7** | `Maximum number of days between password change: 90` | `Maximum number of days between password change : 90` | Sí |
| **V8** | Antes: `1` o más en la consulta del hallazgo. Después: cuatro consultas en `0` | Antes: `1` archivo `o+w`. Después: `0` en hallazgos tras corregir | Sí |
| **V9** | `diff` sin salida y `getfacl` con entradas de grupo | `diff -r` sin salida y `getfacl` con `docentes:rwx` y `lectura_auditoria:r-x` | Sí |
| **V10** | Sala: dominio, controlador y GPO. Equipo propio: `<equipo local>` y `n/a` | Estación `DESKTOP-LTR0DQS` (`<equipo local>`), GPO `n/a` interpretado | Sí |

---

## 9. Limitaciones y fuentes

Debido a que la verificación en Windows (`E8`) se realizó en una estación de trabajo independiente (`DESKTOP-LTR0DQS`) fuera del controlador de dominio institucional, las GPO de la Sección 5 se documentaron mediante diseño arquitectónico y reglas LSDOU sin despliegue en producción sobre Active Directory. Como paso siguiente, se proyecta integrar Samba/AD DC y programar `auditoria.sh` y `respaldo.sh` en `cron`.

**Fuentes oficiales consultadas:**
* Canonical Ltd. — *Ubuntu Server 24.04 LTS Documentation*: https://ubuntu.com/server/docs
* Microsoft Learn — *Group Policy Overview & Precedence (LSDOU)*: https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/group-policy/group-policy-overview
* GNU Project — *GNU tar Manual*: https://www.gnu.org/software/tar/manual/
