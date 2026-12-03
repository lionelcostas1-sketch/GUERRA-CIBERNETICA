CREATE DATABASE IF NOT EXISTS satd_db;
USE satd_db;

CREATE TABLE IF NOT EXISTS rol (
    id_rol INT AUTO_INCREMENT PRIMARY KEY,
    nombre_rol VARCHAR(50) NOT NULL UNIQUE,
    descripcion TEXT
);

CREATE TABLE IF NOT EXISTS usuario (
    id_usuario INT AUTO_INCREMENT PRIMARY KEY,
    nombre VARCHAR(100) NOT NULL,
    apellido VARCHAR(100) NOT NULL,
    email VARCHAR(150) NOT NULL UNIQUE,
    password_hash VARCHAR(255) NOT NULL,
    id_rol INT NOT NULL,
    estado ENUM('activo', 'inactivo') DEFAULT 'activo',
    fecha_creacion TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (id_rol) REFERENCES rol(id_rol)
);

CREATE TABLE IF NOT EXISTS tipo_incidente (
    id_tipo INT AUTO_INCREMENT PRIMARY KEY,
    nombre_tipo VARCHAR(100) NOT NULL UNIQUE,
    descripcion TEXT
);

CREATE TABLE IF NOT EXISTS incidente (
    id_incidente INT AUTO_INCREMENT PRIMARY KEY,
    titulo VARCHAR(200) NOT NULL,
    descripcion TEXT,
    origen VARCHAR(150),
    sistemas_afectados TEXT,
    fecha_deteccion DATETIME DEFAULT CURRENT_TIMESTAMP,
    severidad INT CHECK (severidad BETWEEN 1 AND 5),
    impacto INT CHECK (impacto BETWEEN 1 AND 5),
    probabilidad INT CHECK (probabilidad BETWEEN 1 AND 5),
    riesgo_score INT,
    estado ENUM('Nuevo', 'En análisis', 'En respuesta', 'Resuelto', 'Cerrado') DEFAULT 'Nuevo',
    id_tipo INT NOT NULL,
    id_analista INT,
    prioridad ENUM('baja', 'media', 'alta', 'critica'),
    FOREIGN KEY (id_tipo) REFERENCES tipo_incidente(id_tipo),
    FOREIGN KEY (id_analista) REFERENCES usuario(id_usuario)
);

CREATE TABLE IF NOT EXISTS recomendacion (
    id_recom INT AUTO_INCREMENT PRIMARY KEY,
    id_incidente INT NOT NULL,
    accion_sugerida TEXT NOT NULL,
    prioridad ENUM('baja', 'media', 'alta', 'critica'),
    fecha_generacion TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    id_tipo INT,
    FOREIGN KEY (id_incidente) REFERENCES incidente(id_incidente),
    FOREIGN KEY (id_tipo) REFERENCES tipo_incidente(id_tipo)
);

CREATE TABLE IF NOT EXISTS decision (
    id_decision INT AUTO_INCREMENT PRIMARY KEY,
    id_incidente INT NOT NULL,
    accion_tomada TEXT NOT NULL,
    responsable INT NOT NULL,
    fecha_decision TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    resultado TEXT,
    observaciones TEXT,
    FOREIGN KEY (id_incidente) REFERENCES incidente(id_incidente),
    FOREIGN KEY (responsable) REFERENCES usuario(id_usuario)
);

CREATE TABLE IF NOT EXISTS log_auditoria (
    id_log INT AUTO_INCREMENT PRIMARY KEY,
    id_usuario INT,
    id_incidente INT,
    accion VARCHAR(100) NOT NULL,
    descripcion TEXT,
    fecha_hora TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    ip_origen VARCHAR(45),
    FOREIGN KEY (id_usuario) REFERENCES usuario(id_usuario),
    FOREIGN KEY (id_incidente) REFERENCES incidente(id_incidente)
);

INSERT IGNORE INTO rol (id_rol, nombre_rol, descripcion) VALUES
(1, 'Administrador', 'Gestión total del sistema'),
(2, 'Analista', 'Analista de ciberseguridad'),
(3, 'Comandante', 'Comandante de crisis'),
(4, 'Operador', 'Operador de monitoreo'),
(5, 'Auditor', 'Auditor del sistema');

INSERT IGNORE INTO tipo_incidente (id_tipo, nombre_tipo, descripcion) VALUES
(1, 'Ransomware', 'Ataque de ransomware que cifra sistemas'),
(2, 'DDoS', 'Ataque de denegación de servicio distribuido'),
(3, 'Intrusión SCADA', 'Intrusión en sistemas de control industrial'),
(4, 'Desinformación', 'Campaña de desinformación en redes sociales'),
(5, 'Phishing', 'Ataque de phishing o ingeniería social');

-- Password: admin123 (hash bcrypt)
INSERT IGNORE INTO usuario (nombre, apellido, email, password_hash, id_rol) VALUES
('Admin', 'Sistema', 'admin@satd.bo', '$2b$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy', 1);
