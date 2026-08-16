import express from "express";
import path from "path";
import { fileURLToPath } from "url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
const PORT = 3000;

app.use(express.json());

// API health endpoint
app.get("/api/health", (req, res) => {
  res.json({
    status: "ok",
    protocol: "Zero Protocol",
    version: "0.1.0-alpha.1",
    nodes_online: 4,
    privacy_level: 3,
    pq_kem: "ML-KEM-768"
  });
});

// API network status endpoint
app.get("/api/network/nodes", (req, res) => {
  res.json([
    { role: "Guard", ip: "89.167.84.13:9001", pk: "4a8f3c2e1b6d9a7f", status: "online", peers: 3, location: "DE" },
    { role: "Mix1", ip: "204.168.177.167:9002", pk: "7e2d5c8b4a1f6e3d", status: "online", peers: 3, location: "US-E" },
    { role: "Mix2", ip: "204.168.174.147:9003", pk: "9c1e4b7d2a8f5c3e", status: "online", peers: 2, location: "US-E" },
    { role: "Exit", ip: "204.168.195.49:9004", pk: "3f6a9c2e5b8d1a7c", status: "online", peers: 2, location: "US-E" }
  ]);
});

// Serve visualization directory statically
const visualizationPath = path.join(__dirname, "visualization");
app.use(express.static(visualizationPath));
app.use(express.static(__dirname));

// Route index to visualization/index.html
app.get("*", (req, res) => {
  res.sendFile(path.join(visualizationPath, "index.html"));
});

app.listen(PORT, "0.0.0.0", () => {
  console.log(`Zero Protocol visualizer running on http://0.0.0.0:${PORT}`);
});
