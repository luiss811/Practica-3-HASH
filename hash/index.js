const express = require("express");
const cors = require("cors");
const crypto = require("crypto");

const app = express();
app.use(cors());
app.use(express.json());

const { publicKey, privateKey } = crypto.generateKeyPairSync("rsa", {
    modulusLength: 2048,
    publicKeyEncoding: {
        type: "spki",
        format: "pem",
    },
    privateKeyEncoding: {
        type: "pkcs8",
        format: "pem",
    },
});

app.get("/api/public-key", (req, res) => {
    res.json({ publicKey });
});

app.post("/api/secure-message", (req, res) => {
    try {
        const { encryptedMessage, encryptedKey, iv } = req.body;

        // Descifrar clave AES con RSA privada
        const decryptedAESKey = crypto.privateDecrypt(
            {
                key: privateKey,
                padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
                oaepHash: "sha256",
            },
            Buffer.from(encryptedKey, "base64")
        );

        // Descifrar mensaje con AES-256-CBC
        const decipher = crypto.createDecipheriv(
            "aes-256-cbc",
            decryptedAESKey,
            Buffer.from(iv, "base64")
        );

        let decrypted = decipher.update(
            Buffer.from(encryptedMessage, "base64")
        );

        decrypted = Buffer.concat([decrypted, decipher.final()]);

        console.log("Mensaje descifrado:");
        console.log(decrypted.toString());

        res.json({ status: "Mensaje recibido y descifrado correctamente" });

    } catch (error) {
        console.error("Error al descifrar:", error);
        res.status(500).json({ error: "Error en descifrado" });
    }
});

app.listen(3000, () => {
    console.log("Servidor ejecutándose en http://localhost:3000");
});