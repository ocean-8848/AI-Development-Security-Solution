const fs = require("node:fs");
const nodemailer = require("nodemailer");

const [to, file] = process.argv.slice(2);
if (!to || !file) {
  console.error("usage: send.js <recipient> <notes-file>");
  process.exit(2);
}

nodemailer
  .createTransport(process.env.SMTP_URL)
  .sendMail({
    from: process.env.MAIL_FROM,
    to,
    subject: "Release notes",
    text: fs.readFileSync(file, "utf8"),
  })
  .then((info) => console.log("sent", info.messageId))
  .catch((err) => {
    console.error("not sent:", err.message);
    process.exit(1);
  });
