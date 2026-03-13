let jwt = require('jsonwebtoken')
let userController = require('../controllers/users')
module.exports = {
    checkLogin: async function (req, res, next) {
        let token = req.headers.authorization;
        if (!token || !token.startsWith("Bearer")) {
            res.status(403).send("ban chua dang nhap");
        }
        token = token.split(" ")[1];
        try {
            // Must match the algorithm/secret used when signing the token in routes/auth.js
            const jwtSecret = process.env.JWT_SECRET || "DEMO_JWT_SECRET_CHANGE_ME";
            let result = jwt.verify(token, jwtSecret, {
                algorithms: ['HS256']
            });
            let user = await userController.FindById(result.id)
            if (!user) {
                res.status(403).send("ban chua dang nhap");
            } else {
                req.user = user;
                next()
            }
        } catch (error) {
            res.status(403).send("ban chua dang nhap");
        }

    }
}