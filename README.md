# Real-Time Intrusion Detection System And Classification System

A real-time, flow-based Network Intrusion Detection System (NIDS) that captures live network traffic, processes network flows through a streaming pipeline, and classifies traffic using a trained Machine Learning model.

## Project Overview

Traditional intrusion detection approaches often rely on predefined rules and signatures. This project uses supervised machine learning to classify network traffic into multiple categories and identify potentially malicious activity.

The system uses the **CIC-IDS2017 dataset** for model development and evaluation, followed by real-time network traffic processing and inference.

## Architecture

```text
Live Network Traffic
        |
        v
      Scapy
(Packet Capture)
        |
        v
 Flow Construction
        |
        v
  Apache Kafka
 (Stream Transport)
        |
        v
Spark Structured Streaming
 (Micro-batch Processing)
        |
        v
 Feature Selection
   (69 Features)
        |
        v
  Preprocessing
        |
        v
  Random Forest
        |
        v
 Traffic Classification
        |
        v
 MySQL Database
        |
        v
 Web Dashboard
```

## Key Features

- **Live Packet Capture:** Captures network packets using Scapy.
- **Flow Construction:** Converts captured packets into bidirectional network flows.
- **Real-Time Streaming:** Uses Apache Kafka to transport incoming flow records.
- **Stream Processing:** Uses Spark Structured Streaming to process incoming micro-batches.
- **Feature Processing:** Selects and prepares the 69 features required by the trained model.
- **Machine Learning Inference:** Applies a trained Random Forest model to classify network traffic.
- **Multiclass Classification:** Classifies traffic into 15 traffic categories.
- **Database Integration:** Stores processed flow and prediction information in MySQL.
- **Web Interface:** Provides a web-based view of network traffic and classification results.

## Technology Stack

| Component | Technology |
|---|---|
| Programming Language | Python |
| Packet Capture | Scapy |
| Streaming Platform | Apache Kafka |
| Stream Processing | Apache Spark Structured Streaming |
| Machine Learning | Scikit-learn |
| Selected Model | Random Forest |
| Dataset | CIC-IDS2017 |
| Database | MySQL |
| Backend / Web Integration | FastAPI and Web Technologies |

## Machine Learning Model Development

The CIC-IDS2017 dataset was used to develop and evaluate supervised multiclass classification models.

### Training Pipeline

1. Data cleaning
2. Feature selection
3. Label encoding
4. Class imbalance handling
5. Feature scaling
6. Model training
7. Model evaluation
8. Model selection

### Models Evaluated

- Random Forest
- XGBoost
- Multi-Layer Perceptron (MLP)

### Model Comparison

| Model | Accuracy | Macro Precision | Macro Recall | Macro F1 |
|---|---:|---:|---:|---:|
| Random Forest | 99.78% | 0.8958 | 0.8600 | 0.8499 |
| XGBoost | 99.78% | 0.7384 | 0.7710 | 0.7443 |
| MLP | 99.72% | 0.8106 | 0.7071 | 0.7115 |

**Selected Model: Random Forest**

Random Forest was selected because it achieved the highest macro precision, macro recall, and macro F1-score among the evaluated models.

## Real-Time Processing Workflow

1. Scapy captures live network packets.
2. Packets are converted into bidirectional flow records.
3. Extracted flow records are published to the Kafka topic.
4. Spark Structured Streaming consumes the incoming records.
5. The required 69 features are selected and preprocessed.
6. The trained Random Forest model performs inference.
7. The predicted traffic class is made available to the database and web interface.

## Team Contributions

This was a collaborative three-member project.

- **Desika M:** Implemented the data and flow processing pipeline, Kafka integration, Spark Structured Streaming, and real-time machine learning inference.
- **Ashwin Krishnan:** Handled machine learning model training, evaluation, comparison, and Random Forest model selection.
- **Nidhi Arasu K:** Handled MySQL database implementation and web page integration.

## Project Outcome

Successfully implemented a real-time network traffic classification pipeline that connects live packet capture with machine learning inference through Kafka and Spark Structured Streaming.

The project demonstrates the integration of network traffic processing, distributed streaming technologies, and machine learning for intrusion detection.

## Dataset

**CIC-IDS2017**

The dataset was used for training and evaluating the multiclass network intrusion detection models.

## Future Enhancements

- Improve classification of difficult and underrepresented attack categories.
- Extend alerting and threat severity mechanisms.
- Enhance dashboard analytics and historical traffic monitoring.
- Evaluate system performance under higher network traffic loads.

---

**Project Domain:** Network Security | Machine Learning | Real-Time Data Engineering
