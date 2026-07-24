# Inventario de certificados Ansible V1.2

## Alcance aprobado

### Windows

- Certificate Store `LocalMachine`, utilizado para resolver los certificados configurados.
- IIS HTTPS bindings.
- HTTP.sys SSL bindings.

### Linux

- Apache HTTP Server.
- Nginx.
- Tomcat, incluidos elementos `Connector` y referencias basicas `Certificate`.
- Java Keystores: JKS, JCEKS, PKCS12/PFX, BCFKS, `cacerts`, `keystore` y `truststore`.

### Fuera de alcance

- Certificado TLS presentado.
- F5 BIG-IP.
- Kubernetes, cloud, HSM, WebSphere, IBM KDB y Oracle Wallet.

## Principios

- Sin agente.
- No instala paquetes en destinos.
- Linux no requiere Python remoto.
- Linux usa `ansible.builtin.raw` y Bash transmitido por SSH, sin script persistente.
- Windows ejecuta PowerShell por PSRP/WinRM, sin PS1 persistente.
- No exporta claves privadas.
- No prueba passwords por diccionario ni usa `changeit` automaticamente.

## Requisitos

### Execution Node

- Ansible Core o AAP Execution Environment.
- Coleccion `ansible.windows`.
- `pypsrp` y dependencias Kerberos cuando se use PSRP con Kerberos.

### Windows destino

- PowerShell 5.1 o superior.
- PSRP/WinRM HTTPS en TCP 5986.
- Permiso de lectura de `Cert:\LocalMachine`.
- `WebAdministration` si IIS esta instalado.
- Permiso para `netsh http show sslcert`.

### Linux destino

Obligatorios:

- SSH, Bash, `base64`, `find`, `awk`, `sed`, `grep`, `openssl`, `mktemp`.

Opcional:

- `keytool`, necesario para inspeccionar Java Keystores. Si no existe, se reporta `TOOL_MISSING`.

## Instalacion

```bash
ansible-galaxy collection install -r requirements.yml
```

## Validacion de conectividad

Linux sin Python remoto:

```bash
ansible linux -i inventories/production/hosts.yml \
  -m ansible.builtin.raw \
  -a 'hostname; command -v bash; command -v openssl; command -v keytool || true'
```

Windows:

```bash
ansible windows -i inventories/production/hosts.yml \
  -m ansible.windows.win_ping
```

## Piloto sin publicar en la API

```bash
ansible-playbook -i inventories/production/hosts.yml \
  playbooks/inventory-certificates-v1.yml \
  --limit lin-web-01 \
  -e certificate_publish_enabled=false
```

## Publicacion

La publicacion esta desactivada por defecto. Para activarla, inyectar `certificate_api_key` desde AAP o Vault y establecer:

```yaml
certificate_publish_enabled: true
```

## Limitaciones conocidas

- Los keystores protegidos se reportan como `LOCKED_OR_UNREADABLE`. La V1.2 no recibe passwords de keystore.
- Los analizadores Apache y Nginx revisan archivos de configuracion bajo rutas autorizadas. No ejecutan `apachectl -S` ni `nginx -T`.
- Includes generados, variables complejas y rutas construidas en tiempo de ejecucion pueden aparecer como `UNRESOLVED_VARIABLE`.
- Tomcat moderno puede usar estructuras complejas `SSLHostConfig`. La V1.2 detecta `Connector` y referencias basicas `Certificate`, pero debe probarse con ejemplos reales del entorno.
- El parser de `netsh` contempla etiquetas comunes en ingles y espanol. Otras localizaciones requieren patrones adicionales.
- No se usa `become` por defecto. Un archivo sin permisos puede reportarse como no resuelto o no aparecer en una busqueda restringida.

## Validacion estatica incluida

```bash
python3 tests/validate_project.py
```

Python se utiliza solamente para validar el proyecto en el Execution Node o CI, no en los servidores Linux administrados.
