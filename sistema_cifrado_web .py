"""
Sistema de Encriptación y Descifrado Simétrico (AES y Fernet).
Listo para red local (0.0.0.0), localhost y despliegue gratuito en la nube (Render).

Funcionalidades:
- Contador de usuarios activos en tiempo real (latido /ping).
- Modo Encriptar: genera clave, cifra, descifra y muestra los 4 datos obligatorios.
- Modo Descifrar: descifra mensajes externos usando clave (Base64 o .pem) + criptograma.
- Exportación a archivos .txt y .pem.

Requisitos:
    pip install -r requirements.txt

Ejecución local:
    python sistema_cifrado_web.py
"""

import base64
import json
import os
import socket
import threading
import time
import webbrowser
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

HOST = "0.0.0.0"
PUERTO = int(os.environ.get("PORT", 8000))
ES_NUBE = bool(os.environ.get("PORT"))
CARPETA_SALIDA = os.path.join(os.path.dirname(os.path.abspath(__file__)), "archivos_guardados")

# Control de usuarios activos en memoria (protegido contra acceso concurrente)
SESIONES_ACTIVAS: dict[str, float] = {}
BLOQUEO_SESIONES = threading.Lock()
TIEMPO_EXPIRACION_SEG = 15


def obtener_ip_local() -> str:
    """Obtiene la IP local de la máquina en la red Wi-Fi/LAN."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect(("8.8.8.8", 80))
            return sock.getsockname()[0]
    except OSError:
        return "127.0.0.1"


def registrar_ping(session_id: str) -> int:
    """Actualiza la actividad de un usuario y devuelve el total de usuarios activos."""
    ahora = time.time()
    with BLOQUEO_SESIONES:
        if session_id:
            SESIONES_ACTIVAS[session_id] = ahora
        # Eliminar sesiones inactivas mayores a TIEMPO_EXPIRACION_SEG
        expiradas = [
            sid for sid, ultimo in SESIONES_ACTIVAS.items()
            if (ahora - ultimo) > TIEMPO_EXPIRACION_SEG
        ]
        for sid in expiradas:
            del SESIONES_ACTIVAS[sid]
        return len(SESIONES_ACTIVAS)


def eliminar_sesion(session_id: str) -> int:
    """Elimina una sesión al cerrar pestaña o salir y devuelve el total restante."""
    with BLOQUEO_SESIONES:
        SESIONES_ACTIVAS.pop(session_id, None)
        return len(SESIONES_ACTIVAS)


# ==============================================================================
# UTILIDADES PARA FORMATO PEM Y ARCHIVOS
# ==============================================================================

def formatear_pem(clave_texto: str, algoritmo: str) -> str:
    """Envuelve una clave simétrica en encabezados estándar estilo PEM."""
    etiqueta = "AES-256 SYMMETRIC KEY" if algoritmo == "aes" else "FERNET SYMMETRIC KEY"
    return f"-----BEGIN {etiqueta}-----\n{clave_texto.strip()}\n-----END {etiqueta}-----\n"


def limpiar_clave_pem(entrada_clave: str) -> str:
    """Extrae la clave limpia si el usuario pegó el contenido de un archivo .pem."""
    lineas = [
        linea.strip()
        for linea in entrada_clave.strip().splitlines()
        if linea.strip() and not linea.strip().startswith("-----")
    ]
    return "".join(lineas)


# ==============================================================================
# LÓGICA CRIPTOGRÁFICA (CIFRADO Y DESCIFRADO CON CLAVE RECIBIDA)
# ==============================================================================

def cifrar_aes(mensaje_original: str) -> dict:
    """
    Genera una clave AES-256, cifra el mensaje e incluye el nonce dentro del
    paquete Base64 (nonce + criptograma) para poder descifrarlo luego por separado.
    """
    clave_aes = AESGCM.generate_key(bit_length=256)
    nonce = os.urandom(12)
    motor_aes = AESGCM(clave_aes)

    datos_bytes = mensaje_original.encode("utf-8")
    criptograma = motor_aes.encrypt(nonce, datos_bytes, None)

    paquete_cifrado = nonce + criptograma
    mensaje_desencriptado = motor_aes.decrypt(nonce, criptograma, None).decode("utf-8")

    return {
        "algoritmo": "aes",
        "nombre_algoritmo": "AES (AES-256-GCM)",
        "clave_secreta": base64.b64encode(clave_aes).decode("utf-8"),
        "cantidad_caracteres": len(mensaje_original),
        "mensaje_encriptado": base64.b64encode(paquete_cifrado).decode("utf-8"),
        "mensaje_desencriptado": mensaje_desencriptado,
    }


def descifrar_aes_recibido(clave_b64: str, paquete_b64: str) -> str:
    """Descifra un mensaje AES-256-GCM usando la clave y el criptograma recibidos."""
    clave_limpia = limpiar_clave_pem(clave_b64)
    clave_bytes = base64.b64decode(clave_limpia)
    paquete_bytes = base64.b64decode(paquete_b64.strip())

    if len(paquete_bytes) < 13:
        raise ValueError("El mensaje encriptado es demasiado corto o está incompleto.")

    nonce = paquete_bytes[:12]
    criptograma = paquete_bytes[12:]
    motor_aes = AESGCM(clave_bytes)
    return motor_aes.decrypt(nonce, criptograma, None).decode("utf-8")


def cifrar_fernet(mensaje_original: str) -> dict:
    """Genera una clave Fernet, cifra el mensaje original y verifica el descifrado."""
    clave_fernet = Fernet.generate_key()
    motor_fernet = Fernet(clave_fernet)

    datos_bytes = mensaje_original.encode("utf-8")
    mensaje_encriptado = motor_fernet.encrypt(datos_bytes)
    mensaje_desencriptado = motor_fernet.decrypt(mensaje_encriptado).decode("utf-8")

    return {
        "algoritmo": "fernet",
        "nombre_algoritmo": "Fernet (AES-128-CBC + HMAC-SHA256)",
        "clave_secreta": clave_fernet.decode("utf-8"),
        "cantidad_caracteres": len(mensaje_original),
        "mensaje_encriptado": mensaje_encriptado.decode("utf-8"),
        "mensaje_desencriptado": mensaje_desencriptado,
    }


def descifrar_fernet_recibido(clave_texto: str, token_texto: str) -> str:
    """Descifra un token Fernet usando la clave secreta recibida."""
    clave_limpia = limpiar_clave_pem(clave_texto).encode("utf-8")
    motor_fernet = Fernet(clave_limpia)
    return motor_fernet.decrypt(token_texto.strip().encode("utf-8")).decode("utf-8")


# ==============================================================================
# INTERFAZ WEB MINIMALISTA (ESTILO CONSOLA MONOCROMÁTICA / CREMA)
# ==============================================================================

HTML_PAGINA = """<!DOCTYPE html>
<html lang="es">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Consola Criptográfica — Clave Privada</title>
  <style>
    :root {
      --bg: #F6F4EF;
      --surface: #FDFCF9;
      --border: #DDD8CE;
      --ink: #181816;
      --muted: #6E6A63;
      --accent: #181816;
      --accent-hover: #333330;
      --console-bg: #F0EDE6;
    }

    * { box-sizing: border-box; margin: 0; padding: 0; }

    body {
      background-color: var(--bg);
      color: var(--ink);
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      min-height: 100vh;
      display: flex;
      justify-content: center;
      align-items: flex-start;
      padding: 36px 16px;
      line-height: 1.5;
    }

    .ventana {
      width: 100%;
      max-width: 760px;
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 8px;
      box-shadow: 0 8px 24px rgba(24, 24, 22, 0.05);
      overflow: hidden;
    }

    .barra-titulo {
      display: flex;
      justify-content: space-between;
      align-items: center;
      padding: 12px 18px;
      background: var(--console-bg);
      border-bottom: 1px solid var(--border);
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 12px;
      color: var(--muted);
    }

    .puntos { display: flex; gap: 6px; align-items: center; }
    .punto { width: 10px; height: 10px; border-radius: 50%; background: #CFCAC0; }

    .usuarios-badge {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      background: var(--surface);
      border: 1px solid var(--border);
      padding: 3px 10px;
      border-radius: 999px;
      color: var(--ink);
      font-size: 11.5px;
    }

    .indicador-activo {
      width: 7px;
      height: 7px;
      border-radius: 50%;
      background: var(--ink);
    }

    .contenido { padding: 28px; }

    h1 { font-size: 18px; font-weight: 600; letter-spacing: -0.01em; margin-bottom: 4px; }
    .subtitulo { font-size: 13px; color: var(--muted); margin-bottom: 22px; }

    .etiqueta {
      display: block;
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 11px;
      text-transform: uppercase;
      letter-spacing: 0.06em;
      color: var(--muted);
      margin-bottom: 8px;
    }

    .menu-grid {
      display: grid;
      grid-template-columns: 1fr 1fr auto;
      gap: 10px;
      margin-bottom: 18px;
    }

    .modo-grid {
      display: grid;
      grid-template-columns: 1fr 1fr;
      gap: 10px;
      margin-bottom: 20px;
    }

    .btn-opcion {
      background: transparent;
      border: 1px solid var(--border);
      color: var(--ink);
      padding: 10px 14px;
      border-radius: 6px;
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 13px;
      cursor: pointer;
      transition: all 0.15s ease;
      text-align: center;
    }

    .btn-opcion:hover { background: var(--console-bg); }
    .btn-opcion.activo { background: var(--ink); color: var(--surface); border-color: var(--ink); }
    .btn-salir { color: var(--muted); }

    textarea {
      width: 100%;
      padding: 11px 13px;
      border: 1px solid var(--border);
      border-radius: 6px;
      background: var(--bg);
      color: var(--ink);
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 13px;
      margin-bottom: 14px;
      outline: none;
      min-height: 88px;
      resize: vertical;
    }

    textarea:focus { border-color: var(--ink); background: var(--surface); }

    .acciones {
      display: flex;
      justify-content: space-between;
      align-items: center;
      flex-wrap: wrap;
      gap: 10px;
      margin-bottom: 22px;
    }

    .grupo-botones { display: flex; gap: 8px; flex-wrap: wrap; }

    .btn-ejecutar {
      background: var(--accent);
      color: var(--surface);
      border: none;
      padding: 10px 18px;
      border-radius: 6px;
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 13px;
      cursor: pointer;
    }
    .btn-ejecutar:hover { background: var(--accent-hover); }

    .btn-secundario {
      background: transparent;
      color: var(--ink);
      border: 1px solid var(--border);
      padding: 9px 14px;
      border-radius: 6px;
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 12px;
      cursor: pointer;
    }
    .btn-secundario:hover { background: var(--console-bg); }
    .btn-secundario:disabled { opacity: 0.45; cursor: not-allowed; }

    .estado {
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 12px;
      color: var(--muted);
    }

    .consola {
      background: var(--console-bg);
      border: 1px solid var(--border);
      border-radius: 6px;
      padding: 18px;
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 12.5px;
    }

    .consola-vacia { color: var(--muted); }
    .fila-resultado { margin-bottom: 14px; }
    .fila-resultado:last-child { margin-bottom: 0; }
    .clave-campo {
      color: var(--muted);
      font-size: 11px;
      text-transform: uppercase;
      letter-spacing: 0.05em;
      margin-bottom: 3px;
    }
    .valor-campo {
      color: var(--ink);
      word-break: break-all;
      background: var(--surface);
      border: 1px solid var(--border);
      padding: 8px 10px;
      border-radius: 4px;
    }
    .error { color: var(--ink); border-left: 3px solid var(--ink); padding-left: 10px; }
    .oculto { display: none; }
  </style>
</head>
<body>
  <main class="ventana">
    <div class="barra-titulo">
      <div class="puntos">
        <span class="punto"></span>
        <span class="punto"></span>
        <span class="punto"></span>
        <span style="margin-left: 8px;">consola_criptografia.py</span>
      </div>
      <div class="usuarios-badge" title="Usuarios con la página abierta en los últimos 15 segundos">
        <span class="indicador-activo"></span>
        <span>Usuarios activos: <strong id="contador-usuarios">1</strong></span>
      </div>
    </div>

    <div class="contenido">
      <h1>Sistema de Encriptación y Descifrado Simétrico</h1>
      <p class="subtitulo">Práctica N° 2 · AES-256-GCM y Fernet con exportación .txt y .pem</p>

      <span class="etiqueta">1. Selecciona el algoritmo</span>
      <div class="menu-grid">
        <button type="button" class="btn-opcion activo" data-alg="aes" onclick="seleccionarAlgoritmo('aes', this)">
          [1] AES-256-GCM
        </button>
        <button type="button" class="btn-opcion" data-alg="fernet" onclick="seleccionarAlgoritmo('fernet', this)">
          [2] Fernet
        </button>
        <button type="button" class="btn-opcion btn-salir" onclick="salirSesion()">
          [3] Salir
        </button>
      </div>

      <span class="etiqueta">2. Operación</span>
      <div class="modo-grid">
        <button type="button" class="btn-opcion activo" data-modo="cifrar" onclick="seleccionarModo('cifrar', this)">
          Encriptar (generar clave)
        </button>
        <button type="button" class="btn-opcion" data-modo="descifrar" onclick="seleccionarModo('descifrar', this)">
          Descifrar (clave + criptograma)
        </button>
      </div>

      <div id="panel-cifrar">
        <label class="etiqueta" for="mensaje">3. Ingresa el texto a encriptar</label>
        <textarea id="mensaje" placeholder="Escribe aquí el mensaje secreto..."></textarea>
      </div>

      <div id="panel-descifrar" class="oculto">
        <label class="etiqueta" for="clave-recibida">3. Pega la clave secreta (Base64 o contenido .pem)</label>
        <textarea id="clave-recibida" style="min-height: 70px;" placeholder="Pega aquí la clave secreta o el bloque -----BEGIN ... KEY-----"></textarea>

        <label class="etiqueta" for="texto-cifrado">4. Pega el mensaje encriptado</label>
        <textarea id="texto-cifrado" placeholder="Pega aquí el criptograma recibido..."></textarea>
      </div>

      <div class="acciones">
        <div class="grupo-botones">
          <button type="button" class="btn-ejecutar" onclick="ejecutarOperacion()">
            &gt; Ejecutar
          </button>
          <button type="button" id="btn-guardar-txt" class="btn-secundario" onclick="guardarArchivo('txt')" disabled>
            Guardar .txt
          </button>
          <button type="button" id="btn-guardar-pem" class="btn-secundario" onclick="guardarArchivo('pem')" disabled>
            Guardar clave .pem
          </button>
        </div>
        <span class="estado" id="estado">Listo</span>
      </div>

      <span class="etiqueta">Salida de consola</span>
      <section class="consola" id="consola">
        <div class="consola-vacia">Esperando entrada del usuario...</div>
      </section>
    </div>
  </main>

  <script>
    let algoritmoActual = "aes";
    let modoActual = "cifrar";
    let ultimoResultado = null;

    // Identificador único por pestaña para contabilizar usuarios activos
    let sessionId = sessionStorage.getItem("cripto_session_id");
    if (!sessionId) {
      sessionId = (window.crypto && crypto.randomUUID)
        ? crypto.randomUUID()
        : "u_" + Math.random().toString(36).slice(2);
      sessionStorage.setItem("cripto_session_id", sessionId);
    }

    async function enviarPing() {
      try {
        const resp = await fetch("/ping", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ session_id: sessionId })
        });
        if (resp.ok) {
          const data = await resp.json();
          document.getElementById("contador-usuarios").textContent = data.usuarios_activos;
        }
      } catch (_) {}
    }

    // Enviar ping al cargar y cada 5 segundos
    enviarPing();
    const intervaloPing = setInterval(enviarPing, 5000);

    // Avisar al servidor si el usuario cierra la pestaña
    window.addEventListener("beforeunload", () => {
      navigator.sendBeacon("/salir_sesion", JSON.stringify({ session_id: sessionId }));
    });

    function seleccionarAlgoritmo(alg, boton) {
      algoritmoActual = alg;
      document.querySelectorAll(".btn-opcion[data-alg]").forEach(b => b.classList.remove("activo"));
      boton.classList.add("activo");
      document.getElementById("estado").textContent = "Algoritmo: " + alg.toUpperCase();
    }

    function seleccionarModo(modo, boton) {
      modoActual = modo;
      document.querySelectorAll(".btn-opcion[data-modo]").forEach(b => b.classList.remove("activo"));
      boton.classList.add("activo");
      document.getElementById("panel-cifrar").classList.toggle("oculto", modo !== "cifrar");
      document.getElementById("panel-descifrar").classList.toggle("oculto", modo !== "descifrar");
      document.getElementById("estado").textContent = "Modo: " + (modo === "cifrar" ? "Encriptar" : "Descifrar");
    }

    async function ejecutarOperacion() {
      const consola = document.getElementById("consola");
      const estado = document.getElementById("estado");
      let payload = { algoritmo: algoritmoActual, modo: modoActual };

      if (modoActual === "cifrar") {
        const mensaje = document.getElementById("mensaje").value;
        if (!mensaje.trim()) {
          consola.innerHTML = '<div class="error">Error: El texto a encriptar no puede estar vacío.</div>';
          return;
        }
        payload.mensaje = mensaje;
      } else {
        const clave = document.getElementById("clave-recibida").value;
        const cifrado = document.getElementById("texto-cifrado").value;
        if (!clave.trim() || !cifrado.trim()) {
          consola.innerHTML = '<div class="error">Error: Debes ingresar la clave secreta y el mensaje encriptado.</div>';
          return;
        }
        payload.clave = clave;
        payload.cifrado = cifrado;
      }

      estado.textContent = "Procesando...";
      try {
        const resp = await fetch("/procesar", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(payload)
        });
        const datos = await resp.json();

        if (!resp.ok) {
          consola.innerHTML = `<div class="error">${escaparHTML(datos.error || "Error al procesar.")}</div>`;
          estado.textContent = "Error";
          return;
        }

        ultimoResultado = datos;
        document.getElementById("btn-guardar-txt").disabled = false;
        document.getElementById("btn-guardar-pem").disabled = false;

        if (modoActual === "cifrar") {
          consola.innerHTML = `
            <div class="fila-resultado">
              <div class="clave-campo">Algoritmo ejecutado</div>
              <div class="valor-campo">${escaparHTML(datos.nombre_algoritmo)}</div>
            </div>
            <div class="fila-resultado">
              <div class="clave-campo">Clave secreta generada</div>
              <div class="valor-campo">${escaparHTML(datos.clave_secreta)}</div>
            </div>
            <div class="fila-resultado">
              <div class="clave-campo">Cantidad de caracteres del mensaje original</div>
              <div class="valor-campo">${datos.cantidad_caracteres}</div>
            </div>
            <div class="fila-resultado">
              <div class="clave-campo">Mensaje encriptado</div>
              <div class="valor-campo">${escaparHTML(datos.mensaje_encriptado)}</div>
            </div>
            <div class="fila-resultado">
              <div class="clave-campo">Mensaje desencriptado</div>
              <div class="valor-campo">${escaparHTML(datos.mensaje_desencriptado)}</div>
            </div>
          `;
        } else {
          consola.innerHTML = `
            <div class="fila-resultado">
              <div class="clave-campo">Algoritmo utilizado</div>
              <div class="valor-campo">${escaparHTML(datos.nombre_algoritmo)}</div>
            </div>
            <div class="fila-resultado">
              <div class="clave-campo">Cantidad de caracteres recuperados</div>
              <div class="valor-campo">${datos.cantidad_caracteres}</div>
            </div>
            <div class="fila-resultado">
              <div class="clave-campo">Mensaje desencriptado</div>
              <div class="valor-campo">${escaparHTML(datos.mensaje_desencriptado)}</div>
            </div>
          `;
        }
        estado.textContent = "Completado";
      } catch (err) {
        consola.innerHTML = '<div class="error">No se pudo conectar con el servidor.</div>';
        estado.textContent = "Sin conexión";
      }
    }

    async function guardarArchivo(tipo) {
      if (!ultimoResultado) return;
      const estado = document.getElementById("estado");
      try {
        const resp = await fetch("/guardar", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ tipo: tipo, datos: ultimoResultado })
        });
        const res = await resp.json();
        if (!resp.ok) {
          estado.textContent = res.error || "Error al guardar";
          return;
        }

        const blob = new Blob([res.contenido], { type: "text/plain;charset=utf-8" });
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = res.nombre_archivo;
        a.click();
        URL.revokeObjectURL(url);

        estado.textContent = `Descargado: ${res.nombre_archivo}`;
      } catch (err) {
        estado.textContent = "Error al guardar el archivo";
      }
    }

    async function salirSesion() {
      clearInterval(intervaloPing);
      try {
        const resp = await fetch("/salir_sesion", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ session_id: sessionId })
        });
        if (resp.ok) {
          const data = await resp.json();
          document.getElementById("contador-usuarios").textContent = data.usuarios_activos;
        }
      } catch (_) {}

      document.getElementById("mensaje").value = "";
      document.getElementById("clave-recibida").value = "";
      document.getElementById("texto-cifrado").value = "";
      ultimoResultado = null;
      document.getElementById("btn-guardar-txt").disabled = true;
      document.getElementById("btn-guardar-pem").disabled = true;
      document.getElementById("consola").innerHTML =
        '<div class="consola-vacia">Sesión finalizada y limpiada. Recarga la página si deseas volver a entrar.</div>';
      document.getElementById("estado").textContent = "Sesión cerrada";
    }

    function escaparHTML(texto) {
      const div = document.createElement("div");
      div.textContent = String(texto);
      return div.innerHTML;
    }
  </script>
</body>
</html>
"""


# ==============================================================================
# SERVIDOR HTTP MULTIHILO (0.0.0.0 / NUBE)
# ==============================================================================

class ManejadorCifrado(BaseHTTPRequestHandler):
    """Atiende peticiones de cifrado, descifrado, exportación y usuarios activos."""

    def _enviar_json(self, codigo: int, payload: dict) -> None:
        cuerpo = json.dumps(payload).encode("utf-8")
        self.send_response(codigo)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(cuerpo)))
        self.end_headers()
        self.wfile.write(cuerpo)

    def do_GET(self) -> None:
        if self.path == "/":
            cuerpo = HTML_PAGINA.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(cuerpo)))
            self.end_headers()
            self.wfile.write(cuerpo)
        else:
            self.send_error(404, "Ruta no encontrada")

    def do_POST(self) -> None:
        longitud = int(self.headers.get("Content-Length", 0))
        cuerpo_raw = self.rfile.read(longitud).decode("utf-8") if longitud else "{}"

        if self.path == "/ping":
            try:
                datos = json.loads(cuerpo_raw)
                total = registrar_ping(datos.get("session_id", ""))
                self._enviar_json(200, {"usuarios_activos": total})
            except Exception:
                self._enviar_json(200, {"usuarios_activos": 1})

        elif self.path == "/salir_sesion":
            try:
                datos = json.loads(cuerpo_raw)
                total = eliminar_sesion(datos.get("session_id", ""))
                self._enviar_json(200, {"usuarios_activos": total})
            except Exception:
                self._enviar_json(200, {"usuarios_activos": 0})

        elif self.path == "/procesar":
            try:
                datos = json.loads(cuerpo_raw)
                algoritmo = datos.get("algoritmo", "").strip().lower()
                modo = datos.get("modo", "cifrar").strip().lower()

                if modo == "cifrar":
                    mensaje = datos.get("mensaje", "")
                    if not mensaje.strip():
                        self._enviar_json(400, {"error": "El mensaje no puede estar vacío."})
                        return
                    if algoritmo == "aes":
                        self._enviar_json(200, cifrar_aes(mensaje))
                    elif algoritmo == "fernet":
                        self._enviar_json(200, cifrar_fernet(mensaje))
                    else:
                        self._enviar_json(400, {"error": "Algoritmo no válido."})

                elif modo == "descifrar":
                    clave = datos.get("clave", "")
                    cifrado = datos.get("cifrado", "")
                    if not clave.strip() or not cifrado.strip():
                        self._enviar_json(400, {"error": "Falta la clave o el mensaje encriptado."})
                        return

                    if algoritmo == "aes":
                        texto = descifrar_aes_recibido(clave, cifrado)
                        nombre_alg = "AES (AES-256-GCM)"
                    elif algoritmo == "fernet":
                        texto = descifrar_fernet_recibido(clave, cifrado)
                        nombre_alg = "Fernet (AES-128-CBC + HMAC-SHA256)"
                    else:
                        self._enviar_json(400, {"error": "Algoritmo no válido."})
                        return

                    self._enviar_json(200, {
                        "algoritmo": algoritmo,
                        "nombre_algoritmo": nombre_alg,
                        "clave_secreta": limpiar_clave_pem(clave),
                        "cantidad_caracteres": len(texto),
                        "mensaje_encriptado": cifrado.strip(),
                        "mensaje_desencriptado": texto,
                    })
                else:
                    self._enviar_json(400, {"error": "Modo no válido."})

            except (InvalidToken, ValueError, Exception) as exc:
                self._enviar_json(400, {
                    "error": f"No se pudo descifrar. Verifica que la clave, el algoritmo y el criptograma coincidan ({exc})."
                })

        elif self.path == "/guardar":
            try:
                solicitud = json.loads(cuerpo_raw)
                tipo = solicitud.get("tipo", "txt").lower()
                datos = solicitud.get("datos", {})
                algoritmo = datos.get("algoritmo", "aes")
                marca_tiempo = datetime.now().strftime("%Y%m%d_%H%M%S")

                os.makedirs(CARPETA_SALIDA, exist_ok=True)

                if tipo == "pem":
                    nombre_archivo = f"clave_{algoritmo}_{marca_tiempo}.pem"
                    contenido = formatear_pem(datos.get("clave_secreta", ""), algoritmo)
                else:
                    nombre_archivo = f"resultado_{algoritmo}_{marca_tiempo}.txt"
                    contenido = (
                        f"=== SISTEMA DE ENCRIPTACIÓN SIMÉTRICA ===\n"
                        f"Fecha: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n"
                        f"Algoritmo: {datos.get('nombre_algoritmo', '')}\n"
                        f"Clave secreta: {datos.get('clave_secreta', '')}\n"
                        f"Caracteres del mensaje: {datos.get('cantidad_caracteres', 0)}\n"
                        f"Mensaje encriptado: {datos.get('mensaje_encriptado', '')}\n"
                        f"Mensaje desencriptado: {datos.get('mensaje_desencriptado', '')}\n"
                    )

                ruta_completa = os.path.join(CARPETA_SALIDA, nombre_archivo)
                with open(ruta_completa, "w", encoding="utf-8") as archivo:
                    archivo.write(contenido)

                self._enviar_json(200, {
                    "nombre_archivo": nombre_archivo,
                    "contenido": contenido,
                })
            except Exception as exc:
                self._enviar_json(500, {"error": f"No se pudo guardar: {exc}"})

        else:
            self.send_error(404, "Ruta no encontrada")

    def log_message(self, format: str, *args) -> None:
        return


def iniciar_servidor() -> None:
    """Inicia el servidor en 0.0.0.0 para acceso local, red LAN o nube."""
    servidor = ThreadingHTTPServer((HOST, PUERTO), ManejadorCifrado)
    ip_local = obtener_ip_local()

    print(f"Servidor escuchando en http://localhost:{PUERTO}")
    print(f"Acceso para otros usuarios en tu misma red: http://{ip_local}:{PUERTO}")
    print("Presiona Ctrl+C para detener el servidor.")

    if not ES_NUBE:
        threading.Timer(0.5, lambda: webbrowser.open(f"http://localhost:{PUERTO}")).start()

    try:
        servidor.serve_forever()
    except KeyboardInterrupt:
        print("\nServidor detenido por el usuario.")
    finally:
        servidor.server_close()


if __name__ == "__main__":
    iniciar_servidor()