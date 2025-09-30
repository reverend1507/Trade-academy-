import express from "express";
import cors from "cors";
import dotenv from "dotenv";
import mongoose from "mongoose";
import bodyParser from "body-parser";
import bcrypt from "bcryptjs";
import jwt from "jsonwebtoken";
import fetch from "node-fetch";
import { RtcTokenBuilder, RtcRole } from "agora-access-token";

dotenv.config();
const app = express();
app.use(cors());
app.use(bodyParser.json());

// ====== DB CONNECTION ======
mongoose.connect(process.env.MONGO_URI, {
  useNewUrlParser: true,
  useUnifiedTopology: true,
})
.then(() => console.log("✅ MongoDB Connected"))
.catch((err) => console.error("❌ DB Error:", err));

// ====== MODELS ======
const userSchema = new mongoose.Schema({
  fullName: String,
  email: { type: String, unique: true },
  password: String,
  phone: String,
  age: Number,
  role: { type: String, default: "student" },
  course: String,
  paid: { type: Boolean, default: false },
});
const User = mongoose.model("User", userSchema);

const tutorSchema = new mongoose.Schema({
  fullName: String,
  email: { type: String, unique: true },
  password: String,
  verificationImages: [String],
  status: { type: String, default: "pending" }, // pending, approved, rejected
});
const Tutor = mongoose.model("Tutor", tutorSchema);

const adminSchema = new mongoose.Schema({
  email: { type: String, unique: true },
  password: String,
});
const Admin = mongoose.model("Admin", adminSchema);

const examSchema = new mongoose.Schema({
  subject: String,
  questions: [
    {
      question: String,
      options: [String],
      answer: String,
    },
  ],
});
const Exam = mongoose.model("Exam", examSchema);

// ====== MIDDLEWARE ======
const authAdmin = (req, res, next) => {
  const token = req.headers.authorization?.split(" ")[1];
  if (!token) return res.status(401).json({ error: "No token provided" });

  try {
    const decoded = jwt.verify(token, process.env.JWT_SECRET);
    if (decoded.role !== "admin") return res.status(403).json({ error: "Not authorized" });
    req.adminId = decoded.id;
    next();
  } catch (err) {
    return res.status(403).json({ error: "Invalid token" });
  }
};

// ====== AUTH ROUTES ======
app.post("/auth/register", async (req, res) => {
  try {
    const { fullName, email, password, phone, age, course } = req.body;
    const existing = await User.findOne({ email });
    if (existing) return res.status(400).json({ error: "User already exists" });

    const hashed = await bcrypt.hash(password, 10);
    const user = await User.create({ fullName, email, password: hashed, phone, age, course });

    res.json({ message: "User registered", user });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post("/auth/login", async (req, res) => {
  try {
    const { email, password } = req.body;
    const user = await User.findOne({ email });
    if (!user) return res.status(404).json({ error: "User not found" });

    const isMatch = await bcrypt.compare(password, user.password);
    if (!isMatch) return res.status(400).json({ error: "Invalid password" });

    const token = jwt.sign({ id: user._id, role: user.role }, process.env.JWT_SECRET, { expiresIn: "7d" });
    res.json({ message: "Login successful", token, user });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ====== ADMIN ROUTES ======
app.post("/admin/login", async (req, res) => {
  const { email, password } = req.body;
  const admin = await Admin.findOne({ email });
  if (!admin) return res.status(404).json({ error: "Admin not found" });

  const isMatch = await bcrypt.compare(password, admin.password);
  if (!isMatch) return res.status(400).json({ error: "Invalid password" });

  const token = jwt.sign({ id: admin._id, role: "admin" }, process.env.JWT_SECRET, { expiresIn: "7d" });
  res.json({ message: "Admin login successful", token });
});

app.get("/admin/users", authAdmin, async (req, res) => {
  const users = await User.find();
  res.json(users);
});

app.get("/admin/tutors", authAdmin, async (req, res) => {
  const tutors = await Tutor.find();
  res.json(tutors);
});

app.post("/admin/tutor/approve/:id", authAdmin, async (req, res) => {
  const tutor = await Tutor.findByIdAndUpdate(req.params.id, { status: "approved" }, { new: true });
  res.json({ message: "Tutor approved", tutor });
});

app.post("/admin/tutor/reject/:id", authAdmin, async (req, res) => {
  const tutor = await Tutor.findByIdAndUpdate(req.params.id, { status: "rejected" }, { new: true });
  res.json({ message: "Tutor rejected", tutor });
});

// ====== EXAM ROUTES ======
app.post("/admin/exam", authAdmin, async (req, res) => {
  const { subject, questions } = req.body;
  const exam = await Exam.create({ subject, questions });
  res.json({ message: "Exam created", exam });
});

app.get("/admin/exam/:subject", authAdmin, async (req, res) => {
  const exam = await Exam.findOne({ subject: req.params.subject });
  if (!exam) return res.status(404).json({ error: "Exam not found" });
  res.json(exam);
});

// ====== PAYSTACK ROUTES ======
app.post("/payments/init", async (req, res) => {
  const { email, amount } = req.body;
  try {
    const response = await fetch("https://api.paystack.co/transaction/initialize", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${process.env.PAYSTACK_SECRET_KEY}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ email, amount }),
    });
    const data = await response.json();
    res.json(data);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.get("/payments/verify/:reference", async (req, res) => {
  try {
    const response = await fetch(`https://api.paystack.co/transaction/verify/${req.params.reference}`, {
      method: "GET",
      headers: { Authorization: `Bearer ${process.env.PAYSTACK_SECRET_KEY}` },
    });
    const data = await response.json();
    res.json(data);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ====== AGORA ROUTES ======
app.post("/agora/token", (req, res) => {
  const { channelName, uid, role } = req.body;
  if (!channelName || !uid) return res.status(400).json({ error: "channelName and uid required" });

  const agoraRole = role === "publisher" ? RtcRole.PUBLISHER : RtcRole.SUBSCRIBER;
  const expireTime = 3600;
  const currentTime = Math.floor(Date.now() / 1000);
  const privilegeExpireTime = currentTime + expireTime;

  const token = RtcTokenBuilder.buildTokenWithUid(
    process.env.AGORA_APP_ID,
    process.env.AGORA_APP_CERTIFICATE,
    channelName,
    uid,
    agoraRole,
    privilegeExpireTime
  );
  res.json({ token });
});

// ====== START SERVER ======
const PORT = process.env.PORT || 5000;
app.listen(PORT, () => console.log(`🚀 Backend running on port ${PORT}`));
