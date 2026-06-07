const admin = require('firebase-admin');

// Initialize Firebase Admin (Only once per instance)
if (!admin.apps.length) {
    try {
        const serviceAccount = JSON.parse(process.env.FIREBASE_SERVICE_ACCOUNT);
        admin.initializeApp({
            credential: admin.credential.cert(serviceAccount)
        });
    } catch (error) {
        console.error('Error initializing Firebase Admin', error);
    }
}

module.exports = async (req, res) => {
    // Enable CORS for Flutter Web/App
    res.setHeader('Access-Control-Allow-Credentials', true);
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Access-Control-Allow-Methods', 'GET,OPTIONS,PATCH,DELETE,POST,PUT');
    res.setHeader('Access-Control-Allow-Headers', 'X-CSRF-Token, X-Requested-With, Accept, Accept-Version, Content-Length, Content-MD5, Content-Type, Date, X-Api-Version, Authorization');

    if (req.method === 'OPTIONS') {
        res.status(200).end();
        return;
    }

    if (req.method !== 'POST') {
        return res.status(405).json({ error: 'Method not allowed' });
    }

    const { targetUid, newPassword } = req.body;
    if (!targetUid) {
        return res.status(400).json({ error: 'Missing targetUid' });
    }

    const defaultPassword = newPassword || 'Namsho123!';

    // Verify ID Token from headers
    const authHeader = req.headers.authorization;
    if (!authHeader || !authHeader.startsWith('Bearer ')) {
        return res.status(401).json({ error: 'Unauthorized: No token provided' });
    }

    const idToken = authHeader.split('Bearer ')[1];
    
    try {
        const decodedToken = await admin.auth().verifyIdToken(idToken);
        const callerUid = decodedToken.uid;

        // Check if caller is admin in Firestore
        const userDoc = await admin.firestore().collection('users').doc(callerUid).get();
        if (!userDoc.exists || userDoc.data().isAdmin !== true) {
            return res.status(403).json({ error: 'Forbidden: You do not have admin privileges' });
        }

        // Proceed to update user password using Admin SDK
        await admin.auth().updateUser(targetUid, {
            password: defaultPassword
        });

        return res.status(200).json({ success: true, message: `Password reset successfully` });
    } catch (error) {
        console.error('Password reset failed:', error);
        return res.status(500).json({ error: 'Internal Server Error', details: error.message });
    }
};
