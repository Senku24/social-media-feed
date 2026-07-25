const jwt = require('jsonwebtoken');
const env = require('dotenv');

env.config();

const authMiddleware = (req, res, next) => {
    const token = req.headers.token;

    if (!token) {
        return res.status(401).json({message: 'not logged in'});
    }

    try {
        const decoded = jwt.verify(token, process.env.JWT_SECRET);
        userId = decoded.userId;
        req.userId = userId;
        next();
    } catch(error){
        return res.status(401).json({message: 'unauthorized'});
    }
}
module.exports = authMiddleware;