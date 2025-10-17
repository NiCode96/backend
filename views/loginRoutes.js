import express from "express";
import bcrypt from "bcryptjs";
import jwt from "jsonwebtoken";
import DataBase from "../config/DataBase.js";

const router = express.Router();

router.post("/login", async (req, res) => {
  try {
    const { correo, contraseña } = req.body;
    const db = DataBase.getInstance();
    const query = "SELECT * FROM `Usuarios` WHERE `correo` = ?";
    const results = await db.ejecutarQuery(query, [correo]);
    if (!results.length) {
      return res.status(401).json({ error: "Usuario o contraseña incorrectos" });
    }
    const usuario = results[0];
    const match = await bcrypt.compare(contraseña, usuario.contraseña);
    if (!match) {
      return res.status(401).json({ error: "Usuario o contraseña incorrectos" });
    }
    const token = jwt.sign(
      {
        id: usuario.id_Usuarios,
        nombre: usuario.nombre,
        correo: usuario.correo,
        rol: usuario.rol
      },
      process.env.JWT_SECRET,
      { expiresIn: "2h" }
    );
    res.json({
      message: "Login exitoso",
      usuario: {
        id: usuario.id_Usuarios,
        nombre: usuario.nombre,
        correo: usuario.correo,
        rol: usuario.rol
      },
      token
    });
  } catch (error) {
    res.status(500).json({ error: "Error en el servidor" });
  }
});

export default router;
