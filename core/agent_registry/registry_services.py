# FastAPI registry service for agent management
import logging
from fastapi import FastAPI, HTTPException
from typing import List
from sqlalchemy import create_engine, Column, String, Text
from sqlalchemy.orm import sessionmaker, declarative_base
from contextlib import contextmanager

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

app = FastAPI()

# SQLite setup
DATABASE_URL = "sqlite:///./rai_agents.db"
engine = create_engine(DATABASE_URL, connect_args={"check_same_thread": False})
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()

@contextmanager
def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

class Agent(Base):
    __tablename__ = "agents"
    agent_id = Column(String, primary_key=True, index=True)
    endpoint = Column(String)
    receive_endpoint = Column(String)
    agent_metadata = Column(Text, nullable=True)

# Create tables
try:
    Base.metadata.create_all(bind=engine)
    logger.info("Database tables created successfully")
except Exception as e:
    logger.error(f"Error creating database tables: {e}")
    raise

@app.on_event("startup")
async def startup_event():
    logger.info("Registry service starting up...")

@app.get("/")
def root():
    logger.info("Root endpoint accessed")
    return {"message": "RAI Registry Service is running."}

@app.post("/register_agent")
def register_agent(agent: dict):
    logger.info(f"Registering agent: {agent}")
    agent_id = agent.get("agent_id")
    endpoint = agent.get("endpoint")
    receive_endpoint = agent.get("receive_endpoint")
    agent_metadata = agent.get("metadata")
    
    if not agent_id:
        logger.error("Missing agent_id in registration request")
        raise HTTPException(status_code=400, detail="agent_id is required")
    
    try:
        with get_db() as db:
            db_agent = db.query(Agent).filter(Agent.agent_id == agent_id).first()
            if db_agent:
                logger.info(f"Updating existing agent: {agent_id}")
                db_agent.endpoint = endpoint
                db_agent.receive_endpoint = receive_endpoint
                db_agent.agent_metadata = str(agent_metadata)
            else:
                logger.info(f"Creating new agent: {agent_id}")
                db_agent = Agent(
                    agent_id=agent_id,
                    endpoint=endpoint,
                    receive_endpoint=receive_endpoint,
                    agent_metadata=str(agent_metadata)
                )
                db.add(db_agent)
            db.commit()
        return {"message": "Agent registered successfully."}
    except Exception as e:
        logger.error(f"Error registering agent: {e}")
        raise HTTPException(status_code=500, detail=str(e))

@app.post("/register")
def register(agent: dict):
    logger.info("Register endpoint accessed (alias)")
    return register_agent(agent)

@app.get("/agents")
def list_agents():
    logger.info("Listing all agents")
    try:
        with get_db() as db:
            agents = db.query(Agent).all()
            result = {}
            for agent in agents:
                result[agent.agent_id] = {
                    "agent_id": agent.agent_id,
                    "endpoint": agent.endpoint,
                    "receive_endpoint": agent.receive_endpoint,
                    "metadata": agent.agent_metadata
                }
        return result
    except Exception as e:
        logger.error(f"Error listing agents: {e}")
        raise HTTPException(status_code=500, detail=str(e))

