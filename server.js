const express = require('express');
const jwt = require('jsonwebtoken');
const bodyParser = require('body-parser');
const app = express();
const bcrypt = require('bcrypt');

app.use(bodyParser.json());

const JWT_SECRET = 'your-jwt-secret-key';


const users = [
  { id: 1, username: 'user1', password: 'password1', role: 'user' }
];




const authenticateJWT = (req, res, next) => {

  const authHeader = req.headers.authorization;

  if (!authHeader) {
    return res.status(401).json({ message: 'Authorization header missing' });
  }

  
  const token = authHeader.split(' ')[1];

  if (!token) {
    return res.status(401).json({ message: 'Token missing' });
  }

  try {
    
    const decoded = jwt.verify(token, JWT_SECRET);

    
    req.user = decoded;

    next();
  } catch (error) {
    return res.status(403).json({ message: 'Invalid or expired token' });
  }
};


app.get('/profile', authenticateJWT, (req, res) => {
  res.json({ message: 'Profile accessed', user: req.user });
});


app.get('/admin', authenticateJWT, (req, res) => {
  
  if (req.user.role !== 'admin') {
    return res.status(403).json({ message: 'Access denied: admin role required' });
  }

  res.json({ message: 'Admin panel accessed' });
});

app.post('/register', async (req, res) => {
  try {
    const { username, password } = req.body;
   
    
    if (users.find(u => u.username === username)) {
      return res.status(400).json({ message: 'Username already taken' });
    }
   
    
    const saltRounds = 10;
    const hashedPassword = await bcrypt.hash(password, saltRounds);
   
    
    const newUser = {
      id: users.length + 1,
      username,
      password: hashedPassword
    };
   
    users.push(newUser);
   
    res.status(201).json({
      message: 'User registered successfully',
      userId: newUser.id
    });
  } catch (error) {
    res.status(500).json({ message: 'Error registering user' });
  }
});


app.post('/login', async (req, res) => {
  try {
    const { username, password } = req.body;
   
    
    const user = users.find(u => u.username === username);
   
    if (!user) {
      return res.status(401).json({ message: 'Invalid credentials' });
    }
   
    
    const passwordMatch = await bcrypt.compare(password, user.password);
   
    if (!passwordMatch) {
      return res.status(401).json({ message: 'Invalid credentials' });
    }

     const payload = {
    id: user.id,
    username: user.username,
    role: user.role
  };

  
  const token = jwt.sign(payload, JWT_SECRET, { expiresIn: '1h' });


   
    
    res.json({
      message: 'Login successful',
      userId: user.id,token
    });
  } catch (error) {
    res.status(500).json({ message: 'Error logging in' });
  }
});


app.listen(8080, () => {
  console.log('Server running on port 8080');
});






