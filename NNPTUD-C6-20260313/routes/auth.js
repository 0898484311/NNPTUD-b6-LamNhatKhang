var express = require('express');
var router = express.Router();
let userController = require('../controllers/users')
let { RegisterValidator, handleResultValidator } = require('../utils/validatorHandler')
let bcrypt = require('bcrypt')
let jwt = require('jsonwebtoken')
let fs = require('fs');
let path = require('path');
let { checkLogin } = require('../utils/authHandler')
/* GET home page. */
router.post('/register', RegisterValidator, handleResultValidator, async function (req, res, next) {
    try {
        let newUser = userController.CreateAnUser(
            req.body.username,
            req.body.password,
            req.body.email,
            "69aa8360450df994c1ce6c4c"
        );
        await newUser.save();
        res.send({
            message: "dang ki thanh cong"
        });
    } catch (error) {
        // Duplicate key (username/email trùng) hoặc lỗi validate khác
        if (error.code === 11000) {
            res.status(400).send("username hoac email da ton tai");
        } else {
            res.status(400).send(error.message || "dang ki that bai");
        }
    }
});
router.post('/login', async function (req, res, next) {
    try {
        let { username, password } = req.body;
        let getUser = await userController.FindByUsername(username);
        if (!getUser) {
            res.status(403).send("tai khoan khong ton tai");
            return;
        }
        if (getUser.lockTime && getUser.lockTime > Date.now()) {
            res.status(403).send("tai khoan dang bi ban");
            return;
        }
        if (!bcrypt.compareSync(password, getUser.password)) {
            await userController.FailLogin(getUser);
            res.status(403).send("thong tin dang nhap khong dung");
            return;
        }

        await userController.SuccessLogin(getUser);

        // Use HS256 with a shared secret to avoid invalid RSA key crashes
        const jwtSecret = process.env.JWT_SECRET || "DEMO_JWT_SECRET_CHANGE_ME";
        let token = jwt.sign(
            {
                id: getUser._id
            },
            jwtSecret,
            {
                algorithm: 'HS256',
                expiresIn: '30d'
            }
        );
        res.send(token);
    } catch (error) {
        console.error("Login error:", error);
        res.status(500).send("loi dang nhap");
    }
});
router.post('/change-password', checkLogin, async function (req, res, next) {
    try {
        let { oldPassword, newPassword } = req.body;
        if (!oldPassword || !newPassword) {
            res.status(400).send("thieu oldPassword hoac newPassword");
            return;
        }

        let user = req.user;

        if (!bcrypt.compareSync(oldPassword, user.password)) {
            res.status(400).send("mat khau cu khong dung");
            return;
        }

        if (newPassword.length < 8 ||
            !/[a-z]/.test(newPassword) ||
            !/[A-Z]/.test(newPassword) ||
            !/[0-9]/.test(newPassword) ||
            !/[!@#$%^&*(),.?":{}|<>]/.test(newPassword)) {
            res.status(400).send("newPassword khong dat yeu cau do manh");
            return;
        }

        user.password = newPassword;
        await user.save();

        res.send("doi mat khau thanh cong");
    } catch (error) {
        next(error);
    }
});
router.get('/me', checkLogin, function (req, res, next) {
    res.send(req.user)
})


module.exports = router;
