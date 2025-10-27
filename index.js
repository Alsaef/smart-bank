// Load environment variables
require('dotenv').config();

const express = require('express');
const cors = require('cors');
const bcrypt = require('bcrypt');
const app = express();
const port = process.env.PORT || 3000;
const cookieParser = require('cookie-parser')
const jwt = require('jsonwebtoken');
// Middleware
app.use(cors({
  origin: ['http://localhost:5173'],
  credentials: true
}));
app.use(express.json());
app.use(cookieParser())


const { MongoClient, ServerApiVersion } = require('mongodb');
const uri = `mongodb+srv://${process.env.DB}:${process.env.password}@cluster0.hwuf8vx.mongodb.net/?appName=Cluster0`;

// Create a MongoClient with a MongoClientOptions object to set the Stable API version
const client = new MongoClient(uri, {
  serverApi: {
    version: ServerApiVersion.v1,
    strict: true,
    deprecationErrors: true,
  }
});

async function run() {
  try {
    // Connect the client to the server	(optional starting in v4.7)
    await client.connect();

    const DB = client.db('smart-bankDB')
    const userCollection = DB.collection('users')


    const verifyToken = (req, res, next) => {


      try {
        const token = req?.cookies?.bankToken; // cookie থেকে token নেওয়া হচ্ছে

        if (!token) {
          return res.status(401).send({ message: 'unauthorized access' });
        }
        const decoded = jwt.verify(token, process.env.Token);
        req.user = decoded;
        next();
      } catch (err) {
        return res.status(401).send({ message: 'unauthorized access' });
      }
    };

    app.post('/api/register', async (req, res) => {
      try {
        const { name, number, pin, role } = req.body

        const existingAccount = await userCollection.findOne({ number: number })

        if (existingAccount) {
          return res.status(201).json({ message: 'Account Is Existing' })
        }

        const pinHash = await bcrypt.hash(pin, 10)
        const user = {
          name: name,
          number: number,
          pin: pinHash,
          role: role,
          ammount:100
        }

        const result = await userCollection.insertOne(user)

        res.status(200).json(result)

      } catch (error) {
        console.log(error.message);
        res.status(500).json({ message: 'Server Internal 500' })
      }
    })

    app.post('/api/login', async (req, res) => {
      try {
        const { number, pin } = req.body
        const user = await userCollection.findOne({ number: number })

        if (!user) {
          return res.status(404).json({ message: 'invalid Account' })
        }

        const isPin = await bcrypt.compare(pin, user.pin)

        if (!isPin) {
          return res.status(404).json({ message: 'invalid Account' })
        }


        const token = jwt.sign({
          number: user.number,
          name: user.name
        }, process.env.Token, { expiresIn: '1d' });

        console.log(token);
        res.cookie('bankToken', token, {
          httpOnly: true,
          secure: false,
          maxAge: 7 * 24 * 60 * 60 * 1000,
          sameSite: 'lax'
        })



        res.status(200).json({ message: 'user login successful', status: true })


      } catch (error) {
        console.log(error.message);
        res.status(500).json({ message: 'Server Internal 500' })
      }
    })


    app.get("/api/me", verifyToken, async (req, res) => {
      try {
        const number = { number: req.user?.number }
        const result = await userCollection.findOne(number)
        res.status(200).json(result)
      } catch (error) {
        console.log(error.message);
        res.status(500).json({ message: 'Server Internal 500' })
      }
    });

    // Send a ping to confirm a successful connection
    await client.db("admin").command({ ping: 1 });
    console.log("Pinged your deployment. You successfully connected to MongoDB!");
  } finally {
    // Ensures that the client will close when you finish/error
    // await client.close();
  }
}
run().catch(console.dir);




app.get('/', (req, res) => {
  res.send('Hello World!');
});

app.listen(port, () => {
  console.log(`Example app listening on port ${port}`);
});
