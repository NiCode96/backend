import { Router } from 'express';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import mysql from 'mysql2/promise';

const router = Router();

const {
  MYSQL_HOST,
  MYSQL_USER,
  MYSQL_PASSWORD,
  MYSQL_DATABASE,
  JWT_SECRET
} = process.env;

// Función para obtener conexión a BD
async function getDb() {
  return mysql.createPool({
    host: MYSQL_HOST,
    port: 3308,
    user: MYSQL_USER,
    password: MYSQL_PASSWORD,
    database: MYSQL_DATABASE,
  });
}

// Middleware para verificar token JWT
const verifyToken = (req, res, next) => {
  const token = req.headers.authorization?.split(' ')[1];
  
  if (!token) {
    return res.status(401).json({ error: 'Token no proporcionado' });
  }

  try {
    console.log('JWT_SECRET disponible:', JWT_SECRET ? 'Sí' : 'No');
    console.log('Token recibido:', token.substring(0, 20) + '...');
    
    const decoded = jwt.verify(token, JWT_SECRET);
    console.log('Token válido para usuario:', decoded.id, decoded.correo);
    req.user = decoded;
    next();
  } catch (error) {
    console.error('Error verificando token:', error.message);
    return res.status(401).json({ error: 'Token inválido' });
  }
};

// POST /auth/register - Registrar nuevo usuario
router.post('/register', verifyToken, async (req, res) => {
  try {
    const { nombre, apellido, correo, contraseña } = req.body;

    // Validaciones básicas
    if (!nombre || !apellido || !correo || !contraseña) {
      return res.status(400).json({ 
        error: 'Todos los campos son requeridos' 
      });
    }

    // Validar formato de email
    const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    if (!emailRegex.test(correo)) {
      return res.status(400).json({ 
        error: 'Formato de correo inválido' 
      });
    }

    // Validar longitud de contraseña
    if (contraseña.length < 6) {
      return res.status(400).json({ 
        error: 'La contraseña debe tener al menos 6 caracteres' 
      });
    }

    const db = await getDb();

    // Verificar si el correo ya existe
    const [existingUser] = await db.query(
      'SELECT id_Usuarios FROM usuarios WHERE correo = ?',
      [correo]
    );

    if (existingUser.length > 0) {
      return res.status(400).json({ 
        error: 'El correo ya está registrado' 
      });
    }

    // Encriptar contraseña
    const saltRounds = 10;
    const hashedPassword = await bcrypt.hash(contraseña, saltRounds);

    // Insertar nuevo usuario
    const [result] = await db.query(
      `INSERT INTO usuarios (nombre, apellido, correo, contraseña, rol) 
       VALUES (?, ?, ?, ?, 'usuario')`,
      [nombre, apellido, correo, hashedPassword]
    );

    // Log para debugging
    console.log('Usuario registrado exitosamente:', {
      id: result.insertId,
      nombre,
      apellido,
      correo
    });

    res.json({
      success: true,
      message: 'Usuario registrado exitosamente',
      user: {
        id: result.insertId,
        nombre,
        apellido,
        correo
      }
    });

  } catch (error) {
    console.error('Error registrando usuario:', error);
    
    // Manejar errores específicos de MySQL
    if (error.code === 'ER_NO_SUCH_TABLE') {
      return res.status(500).json({ 
        error: 'Tabla de usuarios no existe. Contacta al administrador.' 
      });
    }
    
    if (error.code === 'ER_DUP_ENTRY') {
      return res.status(400).json({ 
        error: 'El correo ya está registrado' 
      });
    }

    res.status(500).json({ 
      error: 'Error interno del servidor al registrar usuario' 
    });
  }
});

// POST /auth/login - Iniciar sesión
router.post('/login', async (req, res) => {
  try {
    const { correo, contraseña } = req.body;

    if (!correo || !contraseña) {
      return res.status(400).json({ 
        error: 'Correo y contraseña son requeridos' 
      });
    }

    const db = await getDb();

    // Buscar usuario por correo
    const [users] = await db.query(
      'SELECT id_Usuarios, nombre, apellido, correo, contraseña, rol FROM usuarios WHERE correo = ?',
      [correo]
    );

    if (users.length === 0) {
      return res.status(401).json({ 
        error: 'Credenciales inválidas' 
      });
    }

    const user = users[0];

    // Verificar contraseña
    const isValidPassword = await bcrypt.compare(contraseña, user.contraseña);
    
    if (!isValidPassword) {
      return res.status(401).json({ 
        error: 'Credenciales inválidas' 
      });
    }

    // Generar JWT token
    const token = jwt.sign(
      { 
        id: user.id_Usuarios, 
        correo: user.correo,
        nombre: user.nombre,
        rol: user.rol
      },
      JWT_SECRET,
      { expiresIn: '24h' }
    );

    console.log('Login exitoso:', { id: user.id_Usuarios, correo: user.correo });

    res.json({
      success: true,
      message: 'Login exitoso',
      token,
      user: {
        id: user.id_Usuarios,
        nombre: user.nombre,
        apellido: user.apellido,
        correo: user.correo,
        rol: user.rol
      }
    });

  } catch (error) {
    console.error('Error en login:', error);
    res.status(500).json({ 
      error: 'Error interno del servidor' 
    });
  }
});

// GET /auth/me - Obtener información del usuario actual
router.get('/me', verifyToken, async (req, res) => {
  try {
    const db = await getDb();
    
    const [users] = await db.query(
      'SELECT id_Usuarios, nombre, apellido, correo FROM usuarios WHERE id_Usuarios = ?',
      [req.user.id]
    );

    if (users.length === 0) {
      return res.status(404).json({ 
        error: 'Usuario no encontrado' 
      });
    }

    res.json({
      success: true,
      user: users[0]
    });

  } catch (error) {
    console.error('Error obteniendo usuario:', error);
    res.status(500).json({ 
      error: 'Error interno del servidor' 
    });
  }
});

// GET /auth/validate - Valida el token y devuelve el usuario autenticado
router.get('/validate', verifyToken, async (req, res) => {
  try {
    // req.user viene del token decodificado (incluye id, correo, nombre, rol)
    res.json({
      success: true,
      user: req.user
    });
  } catch (error) {
    res.status(401).json({ success: false, error: 'Token inválido' });
  }
});

export default router;