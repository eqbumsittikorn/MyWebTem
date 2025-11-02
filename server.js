import { app } from './app.js';
import pool from './db.js';

const PORT = 3000;

pool.connect()
    .then(() => {
        console.log('PostgreSQL connected successfully')
        app.listen(PORT, () => {
            console.log(`Server is running on port http://localhost:${PORT}`);
        });
    })
    .catch(err => {
        console.error('PostgreSQL connection failed:', err.message);
        process.exit(1);
    });
