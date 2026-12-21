const mysql = require('mysql2/promise');
const dotenv = require('dotenv');
const path = require('path');

dotenv.config({ path: path.resolve(__dirname, '.env') });

const pool = mysql.createPool({
  host: process.env.DB_HOST || 'localhost',
  port: Number(process.env.DB_PORT || 3306),
  user: process.env.DB_USER || 'root',
  password: process.env.DB_PASSWORD || '',
  database: process.env.DB_NAME || 'security_scanner',
  ssl: process.env.DB_SSL === 'true' ? { rejectUnauthorized: false } : undefined,
  allowPublicKeyRetrieval: true,
  waitForConnections: true,
  connectionLimit: 10
});

module.exports = { pool };
