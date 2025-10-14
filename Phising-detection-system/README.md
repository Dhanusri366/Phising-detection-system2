# AI-Based Phishing Domain Detection System

A comprehensive system for detecting and monitoring phishing domains targeting Critical Sector Entities (CSEs) using machine learning and AI techniques.

## 🚀 Features

- **AI/ML Powered Detection**: Uses Random Forest and Gradient Boosting algorithms
- **Comprehensive Feature Extraction**: Implements all features from Annexure A
- **Real-time Monitoring**: Continuous monitoring of suspected domains
- **Web Dashboard**: User-friendly interface for operators
- **Docker Support**: Easy deployment with containerization
- **IDN Support**: Detection of Internationalized Domain Names
- **Compliance**: Meets all problem statement requirements

## 📋 Requirements

- Python 3.8+
- Docker (optional)

## 🛠 Installation

### Option 1: Using Docker (Recommended)

```bash
# Clone the repository
git clone <repository-url>
cd phishing-detection-system

# Build and run with Docker Compose
docker-compose up --build

# Access the dashboard at http://localhost:5000