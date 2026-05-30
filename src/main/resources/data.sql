-- Insertar roles
INSERT INTO rol (nombre) VALUES ('ROLE_ADMIN');
INSERT INTO rol (nombre) VALUES ('ROLE_USER');

-- Insertar usuarios con contraseñas hasheadas con BCrypt
INSERT INTO usuario (username, password) VALUES ('admin', '$2a$10$oIPHhCNbJvuT2mvGtc5Xcel9ncnxOkBKUouj4xYI.Bq5u2FqwXgvi');
INSERT INTO usuario (username, password) VALUES ('user', '$2a$10$ME9kQt5asIxdCvHpSVbG2ebWqLJ33H7mKbmyWHRcxRQXL/iUS6RIy');

-- Asignar roles a usuarios
INSERT INTO usuario_roles (usuario_id, rol_id) VALUES (1, 1);
INSERT INTO usuario_roles (usuario_id, rol_id) VALUES (2, 2);