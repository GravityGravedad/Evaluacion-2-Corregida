const express = require('express');
const bodyParser = require('body-parser');
const cors = require('cors');
const session = require('express-session');
const cookieParser = require('cookie-parser');
const multer = require('multer');
const path = require('path');

//  CAMBIE AQUI //////////////////////////
const rateLimit = require('express-rate-limit');
////////////////////////////////////////// 

const app = express();
const PORT = process.env.PORT || 3000;

// Configuración de middleware
app.use(bodyParser.json());
app.use(bodyParser.urlencoded({ extended: true }));
app.use(cors());
app.use(cookieParser());
app.use(express.static(path.join(__dirname, 'public')));


// Configuración de sesión sin seguridad
app.use(session({
  secret: 'secreto-muy-inseguro',
  resave: true,
  saveUninitialized: true,
  cookie: { 
    secure: false, 
    httpOnly: false,
    maxAge: 86400000 
  }
}));

// Configuración de multer para subir archivos
const upload = multer({
  dest: 'public/uploads/',
  limits: {
    fileSize: 10 * 1024 * 1024 // 10MB
  },
  fileFilter: (req, file, cb) => {
    // Aceptar cualquier tipo de archivo sin validación
    cb(null, true);
  }
});

// Datos en memoria (sin base de datos)
let posts = [
  {
    id: 1,
    title: 'Bienvenido al blog',
    content: 'Este es el primer post del blog vulnerable',
    author: 'admin',
    date: new Date().toISOString()
  }
];

let users = [
  { id: 1, username: 'admin', password: 'admin123', role: 'admin' },
  { id: 2, username: 'user', password: 'user123', role: 'user' }
];

let comments = [
  {
    id: 1,
    postId: 1,
    content: 'Gran post!',
    author: 'user',
    date: new Date().toISOString()
  }
];

// Middleware para verificar si el usuario está autenticado
function isAuthenticated(req, res, next) {
  if (req.session.user) {
    next();
  } else {
    res.status(401).json({ error: 'No autorizado' });
  }
}

// Rutas de autenticación

//////////////////////////////////////
const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutos
  max: 5, // Máximo 5 intentos
  message: { error: 'Demasiados intentos fallidos, intenta de nuevo más tarde.' }
});
app.post('/api/login', loginLimiter, (req, res) => {
  const { username, password } = req.body;
  ////////////////////////////////////////////////////
  const user = users.find(u => u.username === username && u.password === password);
  
  if (user) {
    req.session.user = user;
    res.json({ message: 'Login exitoso', user: { id: user.id, username: user.username, role: user.role } });
  } else {
    res.status(401).json({ error: 'Credenciales inválidas' });
  }
});

app.post('/api/logout', (req, res) => {
  req.session.destroy();
  res.json({ message: 'Sesión cerrada' });
});

// Rutas de posts
app.get('/api/posts', (req, res) => {
  res.json(posts);
});

app.get('/api/posts/:id', (req, res) => {
  const post = posts.find(p => p.id === parseInt(req.params.id));
  if (post) {
    res.json(post);
  } else {
    res.status(404).json({ error: 'Post no encontrado' });
  }
});
////////////////////////////////////
const { escape } = require('validator');
app.post('/api/posts', isAuthenticated, (req, res) => {
  const title = escape(req.body.title);
  const content = escape(req.body.content);
////////////////////////////////////
  const newPost = {
    id: posts.length + 1,
    title,
    content,
    author: req.session.user.username,
    date: new Date().toISOString()
  };
  
  posts.push(newPost);
  res.status(201).json(newPost);
});

// Rutas de comentarios
app.get('/api/posts/:id/comments', (req, res) => {
  const postId = parseInt(req.params.id);
  const postComments = comments.filter(c => c.postId === postId);
  res.json(postComments);
});

app.post('/api/posts/:id/comments', (req, res) => {
  const postId = parseInt(req.params.id);
  const { content, author } = req.body;
  
  // Vulnerabilidad de lógica de negocio: cualquier usuario puede comentar como cualquier otro
  const newComment = {
    id: comments.length + 1,
    postId,
    content,
    author: author || 'anónimo', // Se puede falsificar el autor
    date: new Date().toISOString()
  };
  
  comments.push(newComment);
  res.status(201).json(newComment);
});

// Ruta para subir archivos
app.post('/api/upload', isAuthenticated, upload.single('file'), (req, res) => {
  if (!req.file) {
    return res.status(400).json({ error: 'No se subió ningún archivo' });
  }
  
  // Vulnerabilidad: no se valida el tipo de archivo
  const fileUrl = `/uploads/${req.file.filename}`;
  res.json({ 
    message: 'Archivo subido exitosamente',
    url: fileUrl
  });
});

// Ruta para obtener información del usuario actual
app.get('/api/user', (req, res) => {
  if (req.session.user) {
    res.json({ user: req.session.user });
  } else {
    res.status(401).json({ error: 'No autenticado' });
  }
});

// Ruta para eliminar posts
app.delete('/api/posts/:id', isAuthenticated, (req, res) => {
  const postId = parseInt(req.params.id);
  const postIndex = posts.findIndex(p => p.id === postId);
  
  if (postIndex !== -1) {
    // Vulnerabilidad: cualquier usuario autenticado puede eliminar cualquier post
    posts.splice(postIndex, 1);
    
    // Eliminar comentarios asociados
    comments = comments.filter(c => c.postId !== postId);
    
    res.json({ message: 'Post eliminado exitosamente' });
  } else {
    res.status(404).json({ error: 'Post no encontrado' });
  }
});

// Iniciar servidor
app.listen(PORT, () => {
  console.log(`Servidor corriendo en http://localhost:${PORT}`);
});