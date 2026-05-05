# WhisperBox Backend API

Secure backend server for end-to-end encrypted messaging application.

## Features

- 🔐 JWT Authentication
- 👤 User Registration & Login
- 🔑 Public Key Management (RSA-4096)
- 💬 Encrypted Message Storage
- 📱 RESTful API

## Tech Stack

- Node.js + Express
- SQLite3 (better-sqlite3)
- JWT for authentication
- bcrypt for password hashing
- Helmet.js for security

## API Endpoints

### Authentication

| Method | Endpoint             | Description       |
| ------ | -------------------- | ----------------- |
| POST   | `/api/auth/register` | Register new user |
| POST   | `/api/auth/login`    | Login user        |

### Users

| Method | Endpoint                        | Description              |
| ------ | ------------------------------- | ------------------------ |
| GET    | `/api/users/search?q=query`     | Search users by username |
| GET    | `/api/users/:userId/public-key` | Get user's public key    |

### Messages

| Method | Endpoint             | Description            |
| ------ | -------------------- | ---------------------- |
| POST   | `/api/messages`      | Send encrypted message |
| GET    | `/api/messages`      | Get user's messages    |
| GET    | `/api/conversations` | Get conversations list |

## Installation

### Prerequisites

- Node.js (v18 or higher)
- npm or yarn

### Setup

1. **Clone the repository**

```bash
git clone <your-repo-url>
cd backend
```
