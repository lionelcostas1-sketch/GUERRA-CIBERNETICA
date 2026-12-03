// ============================================================
// SATD - Sistema de Apoyo a la Toma de Decisiones
// Aplicación completa en un solo archivo
// Stack: Node.js + Express + MySQL + HTML/CSS/JS embebido
// ============================================================

const express = require('express');
const mysql = require('mysql2/promise');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cors = require('cors');
const path = require('path');

// ============================================================
// CONFIGURACIÓN
// ============================================================
const app = express();
const PORT = 3001;
const JWT_SECRET = 'satd_secreto_super_seguro_2026';

app.use(cors());
app.use(express.json());

// Conexión a MySQL
const db = mysql.createPool({
  host: 'localhost',
  user: 'root',
  password: '', // Cambia esto por tu password de MySQL
  database: 'satd_db',
  port: 3306,
  waitForConnections: true,
  connectionLimit: 10
});

// ============================================================
// UTILIDADES: Cálculo de riesgo y recomendaciones
// ============================================================
function calcularRiesgo(severidad, impacto, probabilidad) {
  const score = severidad * impacto * probabilidad;
  let prioridad = 'baja';
  if (score >= 60) prioridad = 'critica';
  else if (score >= 30) prioridad = 'alta';
  else if (score >= 15) prioridad = 'media';
  return { score, prioridad };
}

function generarRecomendacion(tipo, prioridad) {
  const recomendaciones = {
    'Ransomware': {
      'critica': 'Aislar sistemas afectados inmediatamente, activar backups, notificar a autoridades',
      'alta': 'Aislar sistemas, escanear red, preparar restauración desde backups',
      'media': 'Monitorear actividad sospechosa, actualizar antivirus',
      'baja': 'Revisar logs y mantener vigilancia'
    },
    'DDoS': {
      'critica': 'Activar mitigación DDoS, redirigir tráfico, contactar ISP',
      'alta': 'Activar firewall, limitar conexiones, monitorear tráfico',
      'media': 'Configurar rate limiting, revisar reglas de firewall',
      'baja': 'Monitorear patrones de tráfico'
    },
    'Intrusión SCADA': {
      'critica': 'Desconectar sistemas SCADA de red, activar modo manual, notificar inmediatamente',
      'alta': 'Aislar segmentos de red SCADA, auditar accesos',
      'media': 'Revisar logs de acceso, actualizar credenciales',
      'baja': 'Auditoría preventiva de sistemas'
    },
    'Desinformación': {
      'critica': 'Activar protocolo de comunicación oficial, desmentir públicamente',
      'alta': 'Publicar comunicados oficiales, monitorear redes',
      'media': 'Preparar materiales de comunicación',
      'baja': 'Monitorear tendencias en redes sociales'
    },
    'Phishing': {
      'critica': 'Bloquear dominios, resetear credenciales comprometidas',
      'alta': 'Alertar usuarios afectados, bloquear URLs',
      'media': 'Enviar alerta de seguridad a usuarios',
      'baja': 'Actualizar filtros de correo'
    }
  };
  return recomendaciones[tipo]?.[prioridad] || 'Evaluar situación y tomar acción apropiada';
}

// ============================================================
// MIDDLEWARE DE AUTENTICACIÓN
// ============================================================
function authenticate(req, res, next) {
  const token = req.headers.authorization?.split(' ')[1];
  if (!token) return res.status(401).json({ error: 'Token requerido' });
  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    req.user = decoded;
    next();
  } catch (error) {
    res.status(403).json({ error: 'Token inválido' });
  }
}

// ============================================================
// RUTAS API - AUTENTICACIÓN
// ============================================================
app.post('/api/auth/login', async (req, res) => {
  try {
    const { email, password } = req.body;
    const [rows] = await db.query('SELECT * FROM usuario WHERE email = ?', [email]);
    if (rows.length === 0) return res.status(401).json({ error: 'Credenciales inválidas' });
    
    const user = rows[0];
    const valid = await bcrypt.compare(password, user.password_hash);
    if (!valid) return res.status(401).json({ error: 'Credenciales inválidas' });
    
    const token = jwt.sign(
      { id_usuario: user.id_usuario, id_rol: user.id_rol, email: user.email, nombre: user.nombre },
      JWT_SECRET,
      { expiresIn: '8h' }
    );
    
    res.json({ 
      token, 
      user: { 
        id: user.id_usuario, 
        nombre: user.nombre, 
        apellido: user.apellido,
        email: user.email,
        rol: user.id_rol 
      } 
    });
  } catch (error) {
    res.status(500).json({ error: 'Error en el servidor' });
  }
});

// ============================================================
// RUTAS API - INCIDENTES
// ============================================================
app.get('/api/incidentes', authenticate, async (req, res) => {
  try {
    const [rows] = await db.query(`
      SELECT i.*, t.nombre_tipo, u.nombre AS analista_nombre 
      FROM incidente i 
      LEFT JOIN tipo_incidente t ON i.id_tipo = t.id_tipo 
      LEFT JOIN usuario u ON i.id_analista = u.id_usuario 
      ORDER BY i.riesgo_score DESC
    `);
    res.json(rows);
  } catch (error) {
    res.status(500).json({ error: 'Error al listar incidentes' });
  }
});

app.post('/api/incidentes', authenticate, async (req, res) => {
  try {
    const { titulo, descripcion, origen, sistemas_afectados, severidad, impacto, probabilidad, id_tipo } = req.body;
    const { score, prioridad } = calcularRiesgo(severidad, impacto, probabilidad);
    
    const [result] = await db.query(
      `INSERT INTO incidente (titulo, descripcion, origen, sistemas_afectados, severidad, impacto, probabilidad, riesgo_score, id_tipo, prioridad, id_analista) 
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [titulo, descripcion, origen, sistemas_afectados, severidad, impacto, probabilidad, score, id_tipo, prioridad, req.user.id_usuario]
    );
    
    // Generar recomendación automática
    const [tipoRows] = await db.query('SELECT nombre_tipo FROM tipo_incidente WHERE id_tipo = ?', [id_tipo]);
    const accion = generarRecomendacion(tipoRows[0].nombre_tipo, prioridad);
    
    await db.query(
      'INSERT INTO recomendacion (id_incidente, accion_sugerida, prioridad, id_tipo) VALUES (?, ?, ?, ?)',
      [result.insertId, accion, prioridad, id_tipo]
    );
    
    // Log de auditoría
    await db.query(
      'INSERT INTO log_auditoria (id_usuario, id_incidente, accion, descripcion, ip_origen) VALUES (?, ?, ?, ?, ?)',
      [req.user.id_usuario, result.insertId, 'CREAR', `Incidente creado: ${titulo}`, req.ip]
    );
    
    res.status(201).json({ 
      id: result.insertId, 
      score, 
      prioridad, 
      recomendacion: accion 
    });
  } catch (error) {
    res.status(500).json({ error: 'Error al crear incidente' });
  }
});

app.put('/api/incidentes/:id/estado', authenticate, async (req, res) => {
  try {
    const { id } = req.params;
    const { estado } = req.body;
    await db.query('UPDATE incidente SET estado = ? WHERE id_incidente = ?', [estado, id]);
    await db.query(
      'INSERT INTO log_auditoria (id_usuario, id_incidente, accion, descripcion) VALUES (?, ?, ?, ?)',
      [req.user.id_usuario, id, 'ACTUALIZAR', `Estado cambiado a: ${estado}`]
    );
    res.json({ message: 'Estado actualizado' });
  } catch (error) {
    res.status(500).json({ error: 'Error al actualizar' });
  }
});

app.get('/api/incidentes/:id', authenticate, async (req, res) => {
  try {
    const [rows] = await db.query(`
      SELECT i.*, t.nombre_tipo, u.nombre AS analista_nombre 
      FROM incidente i 
      LEFT JOIN tipo_incidente t ON i.id_tipo = t.id_tipo 
      LEFT JOIN usuario u ON i.id_analista = u.id_usuario 
      WHERE i.id_incidente = ?
    `, [req.params.id]);
    if (rows.length === 0) return res.status(404).json({ error: 'Incidente no encontrado' });
    res.json(rows[0]);
  } catch (error) {
    res.status(500).json({ error: 'Error al obtener incidente' });
  }
});

// ============================================================
// RUTAS API - DECISIONES
// ============================================================
app.post('/api/decisiones', authenticate, async (req, res) => {
  try {
    const { id_incidente, accion_tomada, resultado, observaciones } = req.body;
    const [result] = await db.query(
      `INSERT INTO decision (id_incidente, accion_tomada, responsable, resultado, observaciones) 
       VALUES (?, ?, ?, ?, ?)`,
      [id_incidente, accion_tomada, req.user.id_usuario, resultado, observaciones]
    );
    await db.query(
      'INSERT INTO log_auditoria (id_usuario, id_incidente, accion, descripcion) VALUES (?, ?, ?, ?)',
      [req.user.id_usuario, id_incidente, 'DECISION', `Decisión registrada: ${accion_tomada}`]
    );
    res.status(201).json({ id: result.insertId });
  } catch (error) {
    res.status(500).json({ error: 'Error al registrar decisión' });
  }
});

app.get('/api/decisiones/:id_incidente', authenticate, async (req, res) => {
  try {
    const [rows] = await db.query(`
      SELECT d.*, u.nombre AS responsable_nombre 
      FROM decision d 
      LEFT JOIN usuario u ON d.responsable = u.id_usuario 
      WHERE d.id_incidente = ?
    `, [req.params.id_incidente]);
    res.json(rows);
  } catch (error) {
    res.status(500).json({ error: 'Error al obtener decisiones' });
  }
});

// ============================================================
// RUTAS API - RECOMENDACIONES
// ============================================================
app.get('/api/recomendaciones/:id_incidente', authenticate, async (req, res) => {
  try {
    const [rows] = await db.query(`
      SELECT r.*, t.nombre_tipo 
      FROM recomendacion r 
      LEFT JOIN tipo_incidente t ON r.id_tipo = t.id_tipo 
      WHERE r.id_incidente = ?
    `, [req.params.id_incidente]);
    res.json(rows);
  } catch (error) {
    res.status(500).json({ error: 'Error al obtener recomendaciones' });
  }
});

// ============================================================
// RUTAS API - DASHBOARD (estadísticas)
// ============================================================
app.get('/api/dashboard', authenticate, async (req, res) => {
  try {
    const [total] = await db.query('SELECT COUNT(*) as count FROM incidente');
    const [nuevos] = await db.query("SELECT COUNT(*) as count FROM incidente WHERE estado = 'Nuevo'");
    const [analisis] = await db.query("SELECT COUNT(*) as count FROM incidente WHERE estado = 'En análisis'");
    const [respuesta] = await db.query("SELECT COUNT(*) as count FROM incidente WHERE estado = 'En respuesta'");
    const [resueltos] = await db.query("SELECT COUNT(*) as count FROM incidente WHERE estado = 'Resuelto'");
    const [criticos] = await db.query("SELECT COUNT(*) as count FROM incidente WHERE prioridad = 'critica'");
    
    res.json({
      total: total[0].count,
      nuevos: nuevos[0].count,
      en_analisis: analisis[0].count,
      en_respuesta: respuesta[0].count,
      resueltos: resueltos[0].count,
      criticos: criticos[0].count
    });
  } catch (error) {
    res.status(500).json({ error: 'Error al obtener dashboard' });
  }
});

// ============================================================
// RUTAS API - LOG DE AUDITORÍA
// ============================================================
app.get('/api/auditoria', authenticate, async (req, res) => {
  try {
    const [rows] = await db.query(`
      SELECT l.*, u.nombre, u.apellido, i.titulo AS incidente_titulo
      FROM log_auditoria l
      LEFT JOIN usuario u ON l.id_usuario = u.id_usuario
      LEFT JOIN incidente i ON l.id_incidente = i.id_incidente
      ORDER BY l.fecha_hora DESC
      LIMIT 100
    `);
    res.json(rows);
  } catch (error) {
    res.status(500).json({ error: 'Error al obtener auditoría' });
  }
});

// ============================================================
// FRONTEND EMBEBIDO - Servido como HTML estático
// ============================================================
app.get('/', (req, res) => {
  res.send(`
<!DOCTYPE html>
<html lang="es">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>SATD - Sistema de Apoyo a la Toma de Decisiones</title>
  <style>
    * { margin: 0; padding: 0; box-sizing: border-box; font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; }
    body { background: #f0f2f5; min-height: 100vh; }
    
    /* NAVBAR */
    .navbar { background: linear-gradient(135deg, #1a1a2e 0%, #16213e 100%); padding: 15px 30px; display: flex; justify-content: space-between; align-items: center; color: white; box-shadow: 0 2px 10px rgba(0,0,0,0.3); }
    .navbar h1 { font-size: 1.5rem; }
    .navbar .nav-links { display: flex; gap: 20px; align-items: center; }
    .navbar .nav-links button { background: transparent; border: 1px solid rgba(255,255,255,0.3); color: white; padding: 8px 16px; border-radius: 5px; cursor: pointer; transition: all 0.3s; }
    .navbar .nav-links button:hover { background: rgba(255,255,255,0.1); }
    .navbar .user-info { font-size: 0.9rem; opacity: 0.8; }
    
    /* CONTENEDOR PRINCIPAL */
    .container { max-width: 1200px; margin: 30px auto; padding: 0 20px; }
    .page { display: none; }
    .page.active { display: block; }
    
    /* LOGIN */
    .login-container { max-width: 400px; margin: 100px auto; background: white; padding: 40px; border-radius: 10px; box-shadow: 0 5px 20px rgba(0,0,0,0.1); }
    .login-container h2 { text-align: center; margin-bottom: 30px; color: #1a1a2e; }
    .login-container input { width: 100%; padding: 12px; margin-bottom: 15px; border: 1px solid #ddd; border-radius: 5px; font-size: 1rem; }
    .login-container button { width: 100%; padding: 12px; background: linear-gradient(135deg, #667eea 0%, #764ba2 100%); color: white; border: none; border-radius: 5px; font-size: 1rem; cursor: pointer; transition: transform 0.2s; }
    .login-container button:hover { transform: translateY(-2px); }
    .error-msg { color: #dc3545; text-align: center; margin-bottom: 15px; display: none; }
    
    /* DASHBOARD CARDS */
    .stats-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 20px; margin-bottom: 30px; }
    .stat-card { background: white; padding: 25px; border-radius: 10px; box-shadow: 0 2px 10px rgba(0,0,0,0.08); text-align: center; }
    .stat-card h3 { font-size: 2.5rem; margin-bottom: 10px; }
    .stat-card p { color: #666; font-size: 0.9rem; }
    .stat-card.critico h3 { color: #dc3545; }
    .stat-card.nuevo h3 { color: #007bff; }
    .stat-card.analisis h3 { color: #fd7e14; }
    .stat-card.resuelto h3 { color: #28a745; }
    
    /* TABLA */
    .table-container { background: white; padding: 25px; border-radius: 10px; box-shadow: 0 2px 10px rgba(0,0,0,0.08); overflow-x: auto; }
    .table-container h2 { margin-bottom: 20px; color: #1a1a2e; }
    table { width: 100%; border-collapse: collapse; }
    th, td { padding: 12px 15px; text-align: left; border-bottom: 1px solid #eee; }
    th { background: #f8f9fa; font-weight: 600; color: #333; }
    tr:hover { background: #f8f9fa; }
    
    /* BADGES */
    .badge { padding: 4px 10px; border-radius: 20px; font-size: 0.8rem; font-weight: 600; color: white; }
    .badge-critica { background: #dc3545; }
    .badge-alta { background: #fd7e14; }
    .badge-media { background: #ffc107; color: #333; }
    .badge-baja { background: #28a745; }
    .badge-nuevo { background: #007bff; }
    .badge-analisis { background: #fd7e14; }
    .badge-respuesta { background: #6f42c1; }
    .badge-resuelto { background: #28a745; }
    .badge-cerrado { background: #6c757d; }
    
    /* FORMULARIO */
    .form-container { background: white; padding: 30px; border-radius: 10px; box-shadow: 0 2px 10px rgba(0,0,0,0.08); max-width: 700px; margin: 0 auto; }
    .form-container h2 { margin-bottom: 25px; color: #1a1a2e; }
    .form-group { margin-bottom: 20px; }
    .form-group label { display: block; margin-bottom: 8px; font-weight: 600; color: #333; }
    .form-group input, .form-group textarea, .form-group select { width: 100%; padding: 12px; border: 1px solid #ddd; border-radius: 5px; font-size: 1rem; }
    .form-group textarea { min-height: 100px; resize: vertical; }
    .form-row { display: grid; grid-template-columns: repeat(3, 1fr); gap: 15px; }
    .btn-primary { padding: 12px 30px; background: linear-gradient(135deg, #667eea 0%, #764ba2 100%); color: white; border: none; border-radius: 5px; font-size: 1rem; cursor: pointer; transition: transform 0.2s; }
    .btn-primary:hover { transform: translateY(-2px); }
    .btn-success { background: linear-gradient(135deg, #28a745 0%, #20c997 100%); }
    .btn-danger { background: linear-gradient(135deg, #dc3545 0%, #c82333 100%); }
    
    /* MODAL */
    .modal-overlay { display: none; position: fixed; top: 0; left: 0; width: 100%; height: 100%; background: rgba(0,0,0,0.5); z-index: 1000; justify-content: center; align-items: center; }
    .modal-overlay.active { display: flex; }
    .modal { background: white; padding: 30px; border-radius: 10px; max-width: 600px; width: 90%; max-height: 80vh; overflow-y: auto; }
    .modal h3 { margin-bottom: 20px; color: #1a1a2e; }
    .modal .close-btn { float: right; background: none; border: none; font-size: 1.5rem; cursor: pointer; color: #666; }
    
    /* RECOMENDACION BOX */
    .recomendacion-box { background: #e7f3ff; border-left: 4px solid #007bff; padding: 15px; margin: 15px 0; border-radius: 5px; }
    .recomendacion-box strong { color: #007bff; }
    
    /* ALERT */
    .alert { padding: 15px; border-radius: 5px; margin-bottom: 20px; display: none; }
    .alert-success { background: #d4edda; color: #155724; border: 1px solid #c3e6cb; }
    .alert-error { background: #f8d7da; color: #721c24; border: 1px solid #f5c6cb; }
  </style>
</head>
<body>

  <!-- NAVBAR -->
  <nav class="navbar" id="navbar" style="display:none;">
    <h1>🛡️ SATD</h1>
    <div class="nav-links">
      <span class="user-info" id="userInfo"></span>
      <button onclick="showPage('dashboard')">📊 Dashboard</button>
      <button onclick="showPage('crear')">➕ Nuevo Incidente</button>
      <button onclick="showPage('auditoria')">📋 Auditoría</button>
      <button onclick="logout()">🚪 Salir</button>
    </div>
  </nav>

  <!-- LOGIN PAGE -->
  <div id="page-login" class="page active">
    <div class="login-container">
      <h2>🛡️ SATD - Iniciar Sesión</h2>
      <div class="error-msg" id="loginError">Credenciales inválidas</div>
      <input type="email" id="loginEmail" placeholder="Email" value="admin@satd.bo">
      <input type="password" id="loginPassword" placeholder="Contraseña" value="admin123">
      <button onclick="login()">Ingresar</button>
      <p style="text-align:center; margin-top:20px; color:#666; font-size:0.85rem;">
        Demo: admin@satd.bo / admin123
      </p>
    </div>
  </div>

  <!-- DASHBOARD PAGE -->
  <div id="page-dashboard" class="page">
    <div class="container">
      <div class="stats-grid" id="statsGrid"></div>
      <div class="table-container">
        <h2>📋 Incidentes Priorizados</h2>
        <table>
          <thead>
            <tr>
              <th>ID</th>
              <th>Título</th>
              <th>Tipo</th>
              <th>Riesgo</th>
              <th>Prioridad</th>
              <th>Estado</th>
              <th>Acciones</th>
            </tr>
          </thead>
          <tbody id="incidentesTable"></tbody>
        </table>
      </div>
    </div>
  </div>

  <!-- CREAR INCIDENTE PAGE -->
  <div id="page-crear" class="page">
    <div class="container">
      <div class="form-container">
        <h2>➕ Registrar Nuevo Incidente</h2>
        <div class="alert alert-success" id="formSuccess">✅ Incidente registrado exitosamente</div>
        <div class="alert alert-error" id="formError">❌ Error al registrar</div>
        <form onsubmit="crearIncidente(event)">
          <div class="form-group">
            <label>Título del incidente *</label>
            <input type="text" id="fTitulo" required placeholder="Ej: Ataque ransomware en servidor principal">
          </div>
          <div class="form-group">
            <label>Descripción *</label>
            <textarea id="fDescripcion" required placeholder="Describe el incidente..."></textarea>
          </div>
          <div class="form-group">
            <label>Origen del ataque</label>
            <input type="text" id="fOrigen" placeholder="Ej: IP externa, actor desconocido">
          </div>
          <div class="form-group">
            <label>Sistemas afectados</label>
            <input type="text" id="fSistemas" placeholder="Ej: Servidor web, base de datos">
          </div>
          <div class="form-row">
            <div class="form-group">
              <label>Severidad (1-5) *</label>
              <input type="number" id="fSeveridad" min="1" max="5" value="3" required>
            </div>
            <div class="form-group">
              <label>Impacto (1-5) *</label>
              <input type="number" id="fImpacto" min="1" max="5" value="3" required>
            </div>
            <div class="form-group">
              <label>Probabilidad (1-5) *</label>
              <input type="number" id="fProbabilidad" min="1" max="5" value="3" required>
            </div>
          </div>
          <div class="form-group">
            <label>Tipo de incidente *</label>
            <select id="fTipo" required>
              <option value="1">Ransomware</option>
              <option value="2">DDoS</option>
              <option value="3">Intrusión SCADA</option>
              <option value="4">Desinformación</option>
              <option value="5">Phishing</option>
            </select>
          </div>
          <button type="submit" class="btn-primary">🚀 Registrar Incidente</button>
        </form>
        <div id="resultadoForm" style="margin-top:20px;"></div>
      </div>
    </div>
  </div>

  <!-- AUDITORÍA PAGE -->
  <div id="page-auditoria" class="page">
    <div class="container">
      <div class="table-container">
        <h2>📋 Log de Auditoría</h2>
        <table>
          <thead>
            <tr>
              <th>ID</th>
              <th>Usuario</th>
              <th>Incidente</th>
              <th>Acción</th>
              <th>Descripción</th>
              <th>Fecha/Hora</th>
            </tr>
          </thead>
          <tbody id="auditoriaTable"></tbody>
        </table>
      </div>
    </div>
  </div>

  <!-- MODAL DETALLE INCIDENTE -->
  <div class="modal-overlay" id="modalDetalle">
    <div class="modal">
      <button class="close-btn" onclick="cerrarModal()">&times;</button>
      <h3>📄 Detalle del Incidente</h3>
      <div id="modalContent"></div>
    </div>
  </div>

  <!-- MODAL DECISIÓN -->
  <div class="modal-overlay" id="modalDecision">
    <div class="modal">
      <button class="close-btn" onclick="cerrarModalDecision()">&times;</button>
      <h3>⚖️ Registrar Decisión</h3>
      <div id="modalDecisionContent"></div>
    </div>
  </div>

  <script>
    const API = 'http://localhost:3001/api';
    let token = localStorage.getItem('token');
    let currentUser = JSON.parse(localStorage.getItem('user') || 'null');

    // Inicializar
    if (token && currentUser) {
      showMainApp();
    }

    // ============ AUTENTICACIÓN ============
    async function login() {
      const email = document.getElementById('loginEmail').value;
      const password = document.getElementById('loginPassword').value;
      try {
        const res = await fetch(API + '/auth/login', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ email, password })
        });
        const data = await res.json();
        if (!res.ok) throw new Error(data.error);
        token = data.token;
        currentUser = data.user;
        localStorage.setItem('token', token);
        localStorage.setItem('user', JSON.stringify(currentUser));
        showMainApp();
      } catch (error) {
        document.getElementById('loginError').style.display = 'block';
        setTimeout(() => document.getElementById('loginError').style.display = 'none', 3000);
      }
    }

    function logout() {
      token = null;
      currentUser = null;
      localStorage.removeItem('token');
      localStorage.removeItem('user');
      document.getElementById('navbar').style.display = 'none';
      showPage('login');
    }

    function showMainApp() {
      document.getElementById('navbar').style.display = 'flex';
      document.getElementById('userInfo').textContent = '👤 ' + currentUser.nombre;
      showPage('dashboard');
      cargarDashboard();
    }

    // ============ NAVEGACIÓN ============
    function showPage(page) {
      document.querySelectorAll('.page').forEach(p => p.classList.remove('active'));
      document.getElementById('page-' + page).classList.add('active');
      if (page === 'dashboard') cargarDashboard();
      if (page === 'auditoria') cargarAuditoria();
    }

    // ============ DASHBOARD ============
    async function cargarDashboard() {
      try {
        // Stats
        const dashRes = await fetch(API + '/dashboard', { headers: { 'Authorization': 'Bearer ' + token } });
        const stats = await dashRes.json();
        document.getElementById('statsGrid').innerHTML = \`
          <div class="stat-card"><h3>\${stats.total}</h3><p>Total Incidentes</p></div>
          <div class="stat-card critico"><h3>\${stats.criticos}</h3><p>Críticos</p></div>
          <div class="stat-card nuevo"><h3>\${stats.nuevos}</h3><p>Nuevos</p></div>
          <div class="stat-card analisis"><h3>\${stats.en_analisis}</h3><p>En Análisis</p></div>
          <div class="stat-card resuelto"><h3>\${stats.resueltos}</h3><p>Resueltos</p></div>
        \`;

        // Tabla
        const incRes = await fetch(API + '/incidentes', { headers: { 'Authorization': 'Bearer ' + token } });
        const incidentes = await incRes.json();
        const tbody = document.getElementById('incidentesTable');
        tbody.innerHTML = incidentes.map(inc => \`
          <tr>
            <td>\${inc.id_incidente}</td>
            <td><strong>\${inc.titulo}</strong></td>
            <td>\${inc.nombre_tipo || '-'}</td>
            <td><strong>\${inc.riesgo_score}</strong></td>
            <td><span class="badge badge-\${inc.prioridad}">\${inc.prioridad}</span></td>
            <td><span class="badge badge-\${estadoClass(inc.estado)}">\${inc.estado}</span></td>
            <td>
              <button onclick="verDetalle(\${inc.id_incidente})" style="padding:5px 10px; margin-right:5px; cursor:pointer;">👁️ Ver</button>
              <button onclick="abrirDecision(\${inc.id_incidente})" style="padding:5px 10px; cursor:pointer;">⚖️ Decidir</button>
            </td>
          </tr>
        \`).join('');
      } catch (error) {
        console.error('Error cargando dashboard:', error);
      }
    }

    function estadoClass(estado) {
      const map = { 'Nuevo': 'nuevo', 'En análisis': 'analisis', 'En respuesta': 'respuesta', 'Resuelto': 'resuelto', 'Cerrado': 'cerrado' };
      return map[estado] || 'nuevo';
    }

    // ============ CREAR INCIDENTE ============
    async function crearIncidente(e) {
      e.preventDefault();
      const data = {
        titulo: document.getElementById('fTitulo').value,
        descripcion: document.getElementById('fDescripcion').value,
        origen: document.getElementById('fOrigen').value,
        sistemas_afectados: document.getElementById('fSistemas').value,
        severidad: parseInt(document.getElementById('fSeveridad').value),
        impacto: parseInt(document.getElementById('fImpacto').value),
        probabilidad: parseInt(document.getElementById('fProbabilidad').value),
        id_tipo: parseInt(document.getElementById('fTipo').value)
      };

      try {
        const res = await fetch(API + '/incidentes', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'Authorization': 'Bearer ' + token },
          body: JSON.stringify(data)
        });
        const result = await res.json();
        if (!res.ok) throw new Error(result.error);

        document.getElementById('formSuccess').style.display = 'block';
        document.getElementById('formError').style.display = 'none';
        document.getElementById('resultadoForm').innerHTML = \`
          <div class="recomendacion-box">
            <strong>✅ Incidente #\${result.id} registrado</strong><br>
            <strong>Score de Riesgo:</strong> \${result.score}<br>
            <strong>Prioridad:</strong> \${result.prioridad}<br>
            <strong>Recomendación del sistema:</strong><br>
            \${result.recomendacion}
          </div>
        \`;
        e.target.reset();
        setTimeout(() => document.getElementById('formSuccess').style.display = 'none', 5000);
      } catch (error) {
        document.getElementById('formError').style.display = 'block';
        setTimeout(() => document.getElementById('formError').style.display = 'none', 3000);
      }
    }

    // ============ VER DETALLE ============
    async function verDetalle(id) {
      try {
        const [incRes, recRes, decRes] = await Promise.all([
          fetch(API + '/incidentes/' + id, { headers: { 'Authorization': 'Bearer ' + token } }),
          fetch(API + '/recomendaciones/' + id, { headers: { 'Authorization': 'Bearer ' + token } }),
          fetch(API + '/decisiones/' + id, { headers: { 'Authorization': 'Bearer ' + token } })
        ]);
        const inc = await incRes.json();
        const recs = await recRes.json();
        const decs = await decRes.json();

        document.getElementById('modalContent').innerHTML = \`
          <p><strong>ID:</strong> \${inc.id_incidente}</p>
          <p><strong>Título:</strong> \${inc.titulo}</p>
          <p><strong>Tipo:</strong> \${inc.nombre_tipo}</p>
          <p><strong>Descripción:</strong> \${inc.descripcion}</p>
          <p><strong>Origen:</strong> \${inc.origen || '-'}</p>
          <p><strong>Sistemas afectados:</strong> \${inc.sistemas_afectados || '-'}</p>
          <p><strong>Fecha detección:</strong> \${new Date(inc.fecha_deteccion).toLocaleString()}</p>
          <p><strong>Severidad:</strong> \${inc.severidad} | <strong>Impacto:</strong> \${inc.impacto} | <strong>Probabilidad:</strong> \${inc.probabilidad}</p>
          <p><strong>Score de Riesgo:</strong> \${inc.riesgo_score}</p>
          <p><strong>Prioridad:</strong> <span class="badge badge-\${inc.prioridad}">\${inc.prioridad}</span></p>
          <p><strong>Estado:</strong> <span class="badge badge-\${estadoClass(inc.estado)}">\${inc.estado}</span></p>
          <hr style="margin:15px 0;">
          <h4>📌 Recomendaciones del sistema:</h4>
          \${recs.map(r => '<div class="recomendacion-box"><strong>' + r.accion_sugerida + '</strong><br><small>Prioridad: ' + r.prioridad + '</small></div>').join('') || '<p>Sin recomendaciones</p>'}
          <hr style="margin:15px 0;">
          <h4>⚖️ Decisiones registradas:</h4>
          \${decs.map(d => '<p><strong>' + d.accion_tomada + '</strong> por ' + d.responsable_nombre + '<br><small>Resultado: ' + (d.resultado || '-') + '</small></p>').join('') || '<p>Sin decisiones</p>'}
          <hr style="margin:15px 0;">
          <h4>🔄 Cambiar estado:</h4>
          <select id="nuevoEstado" style="padding:8px; margin-right:10px;">
            <option value="Nuevo">Nuevo</option>
            <option value="En análisis">En análisis</option>
            <option value="En respuesta">En respuesta</option>
            <option value="Resuelto">Resuelto</option>
            <option value="Cerrado">Cerrado</option>
          </select>
          <button onclick="cambiarEstado(\${inc.id_incidente})" class="btn-primary" style="padding:8px 15px;">Actualizar</button>
        \`;
        document.getElementById('modalDetalle').classList.add('active');
      } catch (error) {
        alert('Error al cargar detalle');
      }
    }

    async function cambiarEstado(id) {
      const estado = document.getElementById('nuevoEstado').value;
      try {
        await fetch(API + '/incidentes/' + id + '/estado', {
          method: 'PUT',
          headers: { 'Content-Type': 'application/json', 'Authorization': 'Bearer ' + token },
          body: JSON.stringify({ estado })
        });
        alert('Estado actualizado a: ' + estado);
        cerrarModal();
        cargarDashboard();
      } catch (error) {
        alert('Error al actualizar estado');
      }
    }

    function cerrarModal() {
      document.getElementById('modalDetalle').classList.remove('active');
    }

    // ============ DECISIÓN ============
    function abrirDecision(id) {
      document.getElementById('modalDecisionContent').innerHTML = \`
        <p><strong>Incidente ID:</strong> \${id}</p>
        <div class="form-group">
          <label>Acción tomada *</label>
          <textarea id="decAccion" required placeholder="Describe la acción tomada..."></textarea>
        </div>
        <div class="form-group">
          <label>Resultado</label>
          <textarea id="decResultado" placeholder="Describe el resultado..."></textarea>
        </div>
        <div class="form-group">
          <label>Observaciones</label>
          <textarea id="decObservaciones" placeholder="Observaciones adicionales..."></textarea>
        </div>
        <button onclick="registrarDecision(\${id})" class="btn-primary btn-success">✅ Registrar Decisión</button>
      \`;
      document.getElementById('modalDecision').classList.add('active');
    }

    async function registrarDecision(id) {
      const data = {
        id_incidente: id,
        accion_tomada: document.getElementById('decAccion').value,
        resultado: document.getElementById('decResultado').value,
        observaciones: document.getElementById('decObservaciones').value
      };
      if (!data.accion_tomada) return alert('La acción es obligatoria');
      try {
        await fetch(API + '/decisiones', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'Authorization': 'Bearer ' + token },
          body: JSON.stringify(data)
        });
        alert('✅ Decisión registrada');
        cerrarModalDecision();
      } catch (error) {
        alert('Error al registrar decisión');
      }
    }

    function cerrarModalDecision() {
      document.getElementById('modalDecision').classList.remove('active');
    }

    // ============ AUDITORÍA ============
    async function cargarAuditoria() {
      try {
        const res = await fetch(API + '/auditoria', { headers: { 'Authorization': 'Bearer ' + token } });
        const logs = await res.json();
        document.getElementById('auditoriaTable').innerHTML = logs.map(l => \`
          <tr>
            <td>\${l.id_log}</td>
            <td>\${l.nombre} \${l.apellido}</td>
            <td>\${l.incidente_titulo || '-'}</td>
            <td><span class="badge badge-nuevo">\${l.accion}</span></td>
            <td>\${l.descripcion}</td>
            <td>\${new Date(l.fecha_hora).toLocaleString()}</td>
          </tr>
        \`).join('');
      } catch (error) {
        console.error('Error cargando auditoría:', error);
      }
    }
  </script>
</body>
</html>
  `);
});

// ============================================================
// INICIAR SERVIDOR
// ============================================================
app.listen(PORT, () => {
  console.log('╔══════════════════════════════════════════════════╗');
  console.log('║  🛡️  SATD - Sistema de Apoyo a la Toma de       ║');
  console.log('║      Decisiones - Servidor corriendo            ║');
  console.log('╠══════════════════════════════════════════════════╣');
  console.log('║  🌐 Frontend: http://localhost:' + PORT + '            ║');
  console.log('║  🔌 API:      http://localhost:' + PORT + '/api        ║');
  console.log('╠══════════════════════════════════════════════════╣');
  console.log('║  👤 Usuario: admin@satd.bo                      ║');
  console.log('║  🔑 Password: admin123                          ║');
  console.log('╚══════════════════════════════════════════════════╝');
});
