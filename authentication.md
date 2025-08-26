# Rolling Your Own Authentication in Javascript

### Table of Contents

- [Overview](#overview)
- [1. Hashing and Salting Passwords](#1-hashing-and-salting-passwords)
  - [Why Salt and Hash?](#why-salt-and-hash)
  - [Example: Salting and Hashing a Password on Sign-Up](#example-salting-and-hashing-a-password-on-sign-up-nodejs--express--prisma)
  - [Example: Verifying a Password on Sign-In](#example-verifying-a-password-on-sign-in)
- [2. JSON Web Tokens (JWT)](#2-json-web-tokens-jwt)
  - [What is a JWT?](#what-is-a-jwt)
  - [JWT Secret](#jwt-secret)
  - [Example: Sign-In with JWT](#example-sign-in-with-jwt-nodejs--express--prisma)
  - [Why JWT Alone Isn't Enough](#why-jwt-alone-isnt-enough)
  - [Storing JWT in httpOnly Cookie](#storing-jwt-in-httponly-cookie)
  - [Reading the JWT from Cookies on the Backend](#reading-the-jwt-from-cookies-on-the-backend)
  - [Frontend Usage](#frontend-usage)
- [3. Refresh Tokens](#3-refresh-tokens)
  - [How Refresh Tokens Work](#how-refresh-tokens-work)
  - [Example: Sign-In with Refresh Token](#example-sign-in-with-refresh-token)
  - [Example: Session Verification](#example-session-verification)
  - [Example Refresh Token Handler](#example-refresh-token-handler)
  - [Security Benefits of This Approach](#security-benefits-of-this-approach)
  - [Sign-Out Implementation](#sign-out-implementation)
- [Conclusion](#conclusion)

## Overview

This guide explains how to build a secure authentication system from scratch using:

- **Salting and Hashing Passwords**
- **JWT (JSON Web Tokens)**
- **httpOnly cookies**
- **Refresh Tokens**

## 1. Hashing and Salting Passwords

### Why Salt and Hash?

- **Hashing alone is not enough.**

  Think of a password as a key and hashing as a machine that turns it into a long, unique code.

  For example:

      "password123" ──hash──▶ "482c811da5d5b4bc6d497ffa98491e38"

  > Notice: Every time you hash `"password123"`, it produces the **same code**.

- **Hackers exploit this with rainbow tables.**

  Rainbow tables are like cheat sheets of known passwords and their hashes:

      "password123" → "482c811da5d5b4bc6d497ffa98491e38"
      "qwerty123"   → "3fc0a7acf087f549ac2b266baf94b8b1"
      ...

  If a hacker finds `"482c811da5d5b4bc6d497ffa98491e38"` in a database, they immediately know the password is `"password123"`.

- **Salting makes hashes secure.**

  A **salt** is a random string added to the password before hashing. This ensures that even if two users have the same password, their hashes are completely different:

  For example:

      "password123" + "random_salt1" ──hash──▶ "a7b9c3d5e6f48291..."
      "password123" + "random_salt2" ──hash──▶ "f4d2a1c7b8e39012..."

  > Notice: The same password now produces **different hashes** each time.

  **Why this matters:**

  - Breaks rainbow tables: Precomputed tables are useless because each hash is unique.
  - Prevents attackers from knowing that two users share the same password.
  - Adds randomness, making brute-force attacks much harder.

#### Example: Salting and Hashing a Password on Sign-Up (Node.js + Express + Prisma)

Below is a practical example showing how to implement salting and hasing in a Node.js + Express + Prisma setup, **without using external libraries like bcrypt**. This helps illustrate what happens under the hood.

```typescript
import { Request, Response } from "express";
import crypto from "crypto";
import { prisma } from "./prismaClient"; // your Prisma client

export const signUp = async (request: Request, response: Response) => {
  try {
    const { username, password } = request.body;

    // Check if the user already exists
    const existingUser = await prisma.user.findUnique({
      where: { username },
    });

    if (existingUser) {
      return response.status(400).json({ error: "User already exists" });
    }

    //Generate a random salt
    const salt = crypto.randomBytes(32).toString("hex");

    // Hash the password combined with the salt
    const hashedPassword = crypto
      .createHash("sha256")
      .update(password + salt)
      .digest("hex");

    // Store the user with hashed password and salt
    const user = await prisma.user.create({
      data: {
        username,
        password: hashedPassword,
        salt,
      },
    });

    return response
      .status(201)
      .json({ message: "User created!", userId: user.id });
  } catch {
    console.error(error);
    return response.status(500).json({ error: "Internal server error" });
  }
};
```

#### Example: Verifying a Password on Sign-In

Now that we've securely stored the user's **hashed password** and **unique salt** at sign-up, the next step is to handle **sign-in**.

At sign-in, the process works like this:

1. **User submits credentials** (`username` + `password`).
2. **Find the user** in the database by `username`.
3. **Retrieve the stored salt + hashed password**.
4. **Recreate the hash** by combining the submitted password with the stored salt.
5. **Compare** the recreated hash with the stored hash:

- If they match → authentication succeeds.
- If not → reject the request.

This ensures the **no raw passwords are ever stored or compared**.

---

#### Example: Sign-In (Node.js + Express + Prisma)

```typescript
import { Request, Response } from "express";
import crypto from "crypto";
import { prisma } from "./prismaClient"; // your Prisma client

export const signIn = async (request: Request, response: Response) => {
  try {
    const { username, password } = request.body;

    // Find the user
    const user = await prisma.user.findUnique({
      where: { username },
    });

    if (!user) {
      return response
        .status(401)
        .json({ error: "Invalid username or password" });
    }

    // Recreate the hash with the stored salt
    const hashedInput = crypto
      .createHash("sha256")
      .update(password + user.salt)
      .digest("hex");

    // Compare hashes
    if (hashedInput !== user.password) {
      return response
        .status(401)
        .json({ error: "Invalid username or password" });
    }

    // ✅ Password verified
    return response
      .status(200)
      .json({ message: "Sign-in successful", userId: user.id });
  } catch {
    console.error(error);
    return response.status(500).json({ error: "Internal server error" });
  }
};
```

## 2. JSON Web Tokens (JWT)

Now that we can securely verify user credentials, we need a way to keep the user "logged in" without asking for their password on every request.

That's where **JWT (JSON Web Tokens)** come in.

### What is a JWT?

A **JWT (JSON Web Token)** is a string that proves the user’s identity and carries information (the **payload**) with every request.

#### Example: JWT Payload

The payload can contain data like:

```json
{
  "userId": 123,
  "role": "admin"
}
```

Whenever the frontend sends this JWT and the server verifies it, the request includes the user's information from the payload.

This allows the server to identify the user and check their permissions without needing the password again.

### JWT Secret

In order to use JWTs, you need a **secret key**. This secret is used to **sign and verify** your tokens.

- The secret can be any strong string, like a password.
- For maximum security, generate a random secret instead of hardcoding a simple string.
- In Node.js, you can use `crypto.randomBytes()` to generate a strong random secret:

```typescript
import crypto from "crypto";

const JWT_SECRET = crypto.randomBytes(64).toString("hex");
console.log("Your JWT Secret:", JWT_SECRET);
```

> Note: Keep this secret safe and **never commit it to version control**. Use environment variables (process.env.JWT_SECRET) to store it securely.

This secret will be used whenever you create (`jwt.sign`) or verifiy (`jwt.verify`) JWT tokens.

#### Example: Sign-In with JWT (Node.js + Express + Prisma)

```typescript
import { Request, Response } from "express";
import crypto from "crypto";
import jwt from "jsonwebtoken";
import { prisma } from "./prismaClient"; // your Prisma client

const JWT_SECRET = process.env.JWT_SECRET;

export const signIn = async (request: Request, response: Response) => {
  try {
    const { username, password } = request.body;

    // Find the user
    const user = await prisma.user.findUnique({
      where: { username },
    });

    if (!user) {
      return response
        .status(401)
        .json({ error: "Invalid username or password" });
    }

    // Recreate the hash with the stored salt
    const hasedInput = crypto
      .createHash("sha256")
      .update(password + user.salt)
      .digest("hex");

    // Compare hashes
    if (hashedInput !== user.password) {
      return response
        .status(401)
        .json({ error: "Invalid username or password" });
    }

    // ✅ Password verified - create JWT
    const payload = {
      userId: user.id,
      username: user.username,
    };

    const token = jwt.sign(payload, JWT_SECRET);

    return response.status(200).json({ message: "JWT Token created:", token });
  } catch {
    return response.status(500).json({ error: "Internal server error" });
  }
};
```

---

### Why JWT Alone Isn't Enough

Simply creating a JWT and returning it to the frontend **is not fully secure**.

- If the frontend stores the token in `localStorage` or a normal Javascript-accessible cookie, it becomes vulnerable to **XSS (Cross-Site Scripting) attacks**.
- An attacker could inject malicious JavaScript into your site and steal the token, gaining access to user accounts.

To mitigate this, we store JWTs in **httpOnly cookies**.

- `httpOnly` cookies **cannot be accessed by JavaScript** in the browser.
- The cookie is automatically sent with every request to your backend, making authentication seamless.
- The frontend only needs to make requests with `credentials: "include"` to ensure cookies are sent.

---

### Storing JWT in httpOnly Cookie

#### Example: Sending JWT as httpOnly Cookie (Node.js + Express)

```typescript
import { Request, Response } from "express";
import jwt from "jsonwebtoken";

const JWT_SECRET = process.env.JWT_SECRET;

export const signIn = async (request: Request, response: Response) => {
  const { userId, username } = request.body; // assume already verified

  const token = jwt.sign({ userId, username }, JWT_SECRET, { expiresIn: "1h" });

  // Send token as httpOnly cookie
  response
    .cookie("token", token, {
      httpOnly: true,
      secure: process.env.NODE_ENV === "production", // only HTTPS
      maxAge: 3600000, // 1 hour
    })
    .status(200)
    .json({ message: "Sign-in successful" });
};
```

---

### Reading the JWT from Cookies on the Backend

To use the JWT in protected routes, the backend can parse the cookie using `cookie-parser`:

```typescript
import cookieParser from "cookie-parser";
import jwt from "jsonwebtoken";
import express from "express";

const app = express();
app.use(cookieParser());

app.get("/protected", (req, res) => {
  try {
    const token = req.cookies.token;
    if (!token) return res.status(401).json({ error: "No token found" });

    const payload = jwt.verify(token, process.env.JWT_SECRET!);
    return res.status(200).json({ message: "Access granted", user: payload });
  } catch (error) {
    return res.status(401).json({ error: "Invalid token" });
  }
});
```

---

### Frontend Usage

When making requests from the frontend, ensure the cookie is sent automatically:

```typescript
fetch("/protected", {
  method: "GET",
  credentials: "include",
});
```

- `credentials: "include"` ensures the browser sends cookies to the backend.
- No need for the frontend to access the token directly, keeping it safe from XSS

---

## 3. Refresh Tokens

While JWTs solve the authentication problem, they come with a security trade-off:

- **Short-lived tokens** (15 minutes) are more secure but require frequent re-authentication
- **Long-lived tokens** (24 hours) are convenient but pose a greater security risk if compromised

**Refresh tokens** solve this by providing the best of both worlds:

- The **JWT** remains short-lived for security
- A **refresh token** allows automatic renewal without re-entering credentials
- If a refresh token is compromised, it can be revoked from the database

### How Refresh Tokens Work

1. **On sign-in**: Generate both a JWT (short-lived) and a refresh token (random string).
2. **Store the refresh token** in the database associated with the user.
3. **When the JWT expires**: The frontend can use the refresh token to get a new JWT.
4. **Generate a new refresh token** each time to maintain security (token rotation).

#### Example: Sign-In with Refresh Token

Update your sign-in handler to generate and store a refresh token:

```typescript
import { Request, Response } from "express";
import crypto from "crypto";
import jwt from "jsonwebtoken";
import { prisma } from "./prismaClient"; // your Prisma client

const JWT_SECRET = process.env.JWT_SECRET;

export const signIn = async (request: Request, response: Response) => {
  try {
    const { username, password } = request.body;

    // Find the user
    const user = await prisma.user.findUnique({
      where: { username },
    });

    if (!user) {
      return response
        .status(401)
        .json({ error: "Invalid username or password" });
    }

    // Recreate the hash with the stored salt
    const hashedInput = crypto
      .createHash("sha256")
      .update(password + user.salt)
      .digest("hex");

    // Compare hashes
    if (hashedInput !== user.password) {
      return response
        .status(401)
        .json({ error: "Invalid username or password" });
    }

    // ✅ Password verified - create JWT
    const payload = {
      userId: user.id,
      username: user.username,
    };

    const token = jwt.sign(payload, JWT_SECRET);
    const refreshToken = crypto.randomBytes(64).toString("hex");

    // Store/Update refresh token in database
    await prisma.user.update({
      where: { id: user.id },
      data: { refreshToken },
    });

    // Send both tokens as httpOnly cookies
    response.cookie("token", token, {
      httpOnly: true,
      secure: isProduction,
      sameSite: isProduction ? "none" : "lax",
      maxAge: 24 * 60 * 60 * 1000, // 24 hours
    });

    response.cookie("refreshToken", refreshToken, {
      httpOnly: true,
      secure: isProduction,
      sameSite: isProduction ? "none" : "lax",
      maxAge: 24 * 60 * 60 * 1000, // 24 hours
    });

    return response.status(200).json({ message: "Sign-in successful" });
  } catch (error) {
    console.error(error);
    return response.status(500).json({ error: "Internal server error" });
  }
};
```

#### Example: Session Verification

Create a session endpoint to check if the user is authenticated:

```typescript
import { Request, Response } from "express";
import jwt from "jsonwebtoken";

const JWT_SECRET = process.env.JWT_SECRET;

export const session = async (request: Request, response: Response) => {
  try {
    const token = request.cookies.token;

    if (!token) {
      return response
        .status(400)
        .json({ authenticated: false, error: "No token" });
    }

    jwt.verify(token, JWT_SECRET, (error: jwt.VerifyErrors | null) => {
      if (error) {
        return response
          .status(400)
          .json({ authenticated: false, error: "Invalid token" });
      }

      return response.status(200).json({ authenticated: true });
    });
  } catch (error) {
    return response.status(500).json({ authenticated: false, error });
  }
};
```

#### Example Refresh Token Handler

This is the core of the refresh token system. When a JWT expires, this endpoint generates new tokens:

```typescript
import { Request, Response } from "express";
import jwt from "jsonwebtoken";
import crypto from "crypto";
import { prisma } from "./prismaClient";

const JWT_SECRET = process.env.JWT_SECRET;
const isProduction = process.env.NODE_ENV === "production";

export const refresh = async (request: Request, response: Response) => {
  try {
    const refreshToken = request.cookies.refreshToken;

    if (!refreshToken) {
      return response.status(400).json({ error: "No refresh token" });
    }

    // Find user by refresh token
    const user = await prisma.user.findFirst({
      where: { refreshToken },
    });

    if (!user) {
      return response.status(400).json({ error: "Invalid refresh token" });
    }

    // Generate new tokens
    const payload = { userId: user.id, username: user.username };
    const token = jwt.sign(payload, JWT_SECRET, { expiresIn: "15min" });
    const newRefreshToken = crypto.randomBytes(64).toString("hex");

    // Update refresh token in database (token rotation)
    await prisma.user.update({
      where: { id: user.id },
      data: { refreshToken: newRefreshToken },
    });

    // Send new tokens as cookies
    response.cookie("token", token, {
      httpOnly: true,
      secure: isProduction,
      sameSite: isProduction ? "none" : "lax",
      maxAge: 24 * 60 * 60 * 1000, // 24 hours
    });

    response.cookie("refreshToken", newRefreshToken, {
      httpOnly: true,
      secure: isProduction,
      sameSite: isProduction ? "none" : "lax",
      maxAge: 24 * 60 * 60 * 1000, // 24 hours
    });

    return response.status(200).json({ success: true });
  } catch (error) {
    console.error(error);
    return response.status(500).json({ error: "Internal server error" });
  }
};
```

#### Security Benefits of This Approach

1. **Short-lived JWTs** minimize the impact of token theft
2. **Refresh token rotation** ensures each refresh token is used only once
3. **Database storage** allows immediate revocation of refresh tokens
4. **httpOnly cookies** protect against XSS attacks
5. **Automatic refresh** provides seamless user experience

### Sign-Out Implementation

To complete the system, implement sign-out by clearing cookies and removing the refresh token:

```typescript
export const signOut = async (request: Request, response: Response) => {
  try {
    const refreshToken = request.cookies.refreshToken;

    if (refreshToken) {
      // Remove refresh token from database
      await prisma.user.updateMany({
        where: { refreshToken },
        data: { refreshToken: null },
      });
    }

    // Clear cookies
    response.clearCookie("token");
    response.clearCookie("refreshToken");

    return response.status(200).json({ message: "Signed out successfully" });
  } catch (error) {
    return response.status(500).json({ error: "Internal server error" });
  }
};
```

---

## Conclusion

You now have a complete, secure authentication system that includes:

- **Secure password storage** with salting and hashing
- **JWT-based authentication** with httpOnly cookies
- **Refresh token rotation** for seamless, secure sessions
- **XSS protection** through httpOnly cookies

This approach provides both security and user experience, following industry best practices for web authentication.

