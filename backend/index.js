import express from "express";
import dotenv from "dotenv";
import cookieParser from "cookie-parser";
import cors from "cors";
import bcrypt from "bcryptjs";
import jwt from "jsonwebtoken";
import connectDB from "./config/db.js";
import User from "./models/User.js";

import Lead from "./models/Lead.js";
import protect from "./middleware/authMiddleware.js";

dotenv.config();
connectDB();

const app = express();


app.use(express.json());
app.use(cookieParser());


app.use(cors({
  origin: "http://localhost:5173",
  credentials: true,               
}));


app.post("/register", async (req, res) => {
  try {
    const { name, email, password } = req.body;

    const userExists = await User.findOne({ email });
    if (userExists) return res.status(400).json({ message: "User already exists" });

    const hashedPassword = await bcrypt.hash(password, 10);
    const user = await User.create({ name, email, password: hashedPassword });

    res.status(201).json({ message: "User created", userId: user._id });
  } catch (err) {
    res.status(500).json({ message: "Server error" });
  }
});


app.post("/login", async (req, res) => {
  try {
    const { email, password } = req.body;

    const user = await User.findOne({ email });
    if (!user) return res.status(400).json({ message: "Invalid credentials" });

    const isMatch = await bcrypt.compare(password, user.password);
    if (!isMatch) return res.status(400).json({ message: "Invalid credentials" });

    const token = jwt.sign({ id: user._id }, process.env.JWT_SECRET, { expiresIn: "1d" });

    res.cookie("token", token, {
        httpOnly: true,
        secure: false,        
        sameSite: "lax",
    });

    res.json({ message: "Logged in successfully" });
  } catch (err) {
    res.status(500).json({ message: "Server error" });
  }
});


app.get("/me", async (req, res) => {
  try {
    const token = req.cookies.token;
    if (!token) return res.status(401).json({ message: "Token not found" });

    const decoded = jwt.verify(token, process.env.JWT_SECRET);
    const user = await User.findById(decoded.id).select("-password");

    res.json(user);
  } catch (err) {
    res.status(401).json({ message: "Unauthorized" });
  }
});


app.post("/logout", (req, res) => {
  res.clearCookie("token");
  res.json({ message: "Logged out" });
});

app.get("/", (req, res) => {
  res.send("Lead Management System API is running ");
});


app.post("/leads", protect, async (req, res) => {
  try {
    const lead = await Lead.create(req.body);
    res.status(201).json(lead);
  } catch (err) {
    res.status(400).json({ message: "Invalid data" });
  }
});

app.get("leads", protect, async (req, res) => {
  try {
    let { page = 1, limit = 20, ...filters } = req.query;
    page = parseInt(page);
    limit = Math.min(parseInt(limit), 100);

    // Build MongoDB filter dynamically
    const query = {};

    if (filters.email) query.email = { $regex: filters.email, $options: "i" };
    if (filters.company) query.company = { $regex: filters.company, $options: "i" };
    if (filters.city) query.city = { $regex: filters.city, $options: "i" };
    if (filters.status) query.status = filters.status;
    if (filters.source) query.source = filters.source;
    if (filters.is_qualified) query.is_qualified = filters.is_qualified === "true";

    if (filters.score_gt) query.score = { ...query.score, $gt: parseInt(filters.score_gt) };
    if (filters.score_lt) query.score = { ...query.score, $lt: parseInt(filters.score_lt) };
    if (filters.lead_value_gt) query.lead_value = { ...query.lead_value, $gt: parseFloat(filters.lead_value_gt) };
    if (filters.lead_value_lt) query.lead_value = { ...query.lead_value, $lt: parseFloat(filters.lead_value_lt) };

    const total = await Lead.countDocuments(query);
    const leads = await Lead.find(query)
      .skip((page - 1) * limit)
      .limit(limit)
      .sort({ createdAt: -1 });

    res.json({
      data: leads,
      page,
      limit,
      total,
      totalPages: Math.ceil(total / limit),
    });
  } catch (err) {
    res.status(500).json({ message: "Server error" });
  }
});



app.get("/api/leads/:id", protect, async (req, res) => {
  try {
    const lead = await Lead.findById(req.params.id);
    if (!lead) return res.status(404).json({ message: "Lead not found" });
    res.json(lead);
  } catch {
    res.status(400).json({ message: "Invalid ID" });
  }
});


app.put("/api/leads/:id", protect, async (req, res) => {
  try {
    const lead = await Lead.findByIdAndUpdate(req.params.id, req.body, { new: true });
    if (!lead) return res.status(404).json({ message: "Lead not found" });
    res.json(lead);
  } catch {
    res.status(400).json({ message: "Invalid credential" });
  }
});

// Delete Lead
app.delete("/api/leads/:id", protect, async (req, res) => {
  try {
    const lead = await Lead.findByIdAndDelete(req.params.id);
    if (!lead) return res.status(404).json({ message: "Lead not found" });
    res.json({ message: "Lead deleted" });
  } catch {
    res.status(400).json({ message: "Invalid credential" });
  }
});

const PORT = process.env.PORT || 4000;
app.listen(PORT, () => console.log(`Server running on port: ${PORT}`));
