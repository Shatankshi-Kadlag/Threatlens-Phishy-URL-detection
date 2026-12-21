# ThreatLens – Explainable Phishing URL Detection Using Machine Learning

ThreatLens is a machine learning-based phishing URL detection project that identifies potentially malicious URLs and distinguishes them from legitimate ones. It uses a Random Forest classifier to analyze URL characteristics and provides a risk score along with explanations to make predictions easier to understand.

## Overview

The project focuses on detecting phishing URLs through machine learning and URL-based feature extraction. Instead of simply classifying a URL as safe or phishing, ThreatLens also highlights factors that may contribute to the prediction.

## Features

- Phishing and legitimate URL classification.
- URL feature extraction using Python.
- Random Forest machine learning classifier.
- Risk score generation using prediction probabilities.
- Explainable predictions based on URL characteristics.
- Detection insights related to HTTPS usage, subdomains, suspicious keywords, and URL length.

## Technologies Used

- Python
- Scikit-learn
- Pandas
- NumPy
- Streamlit
- Jupyter Notebook

## Machine Learning Model

**Algorithm:** Random Forest Classifier

The model uses 11 extracted URL features to identify patterns associated with phishing and legitimate URLs.

The prediction output includes:
- URL classification (Safe / Phishing).
- Risk score.
- Explanations based on selected URL characteristics.

## Dataset

The project uses phishing and legitimate URL datasets, including the PhiUSIIL phishing URL dataset and additional URL datasets.

The data is processed to prepare URL samples for machine learning classification.

## Explainability

ThreatLens provides understandable insights into URL characteristics, including:

- HTTPS usage.
- Number of subdomains.
- Presence of suspicious keywords.
- URL length.

These indicators help users understand potential warning signs behind a prediction.

## Future Scope

- Improve detection accuracy using additional URL features.
- Add real-time URL scanning.
- Expand explainability with feature importance and visual insights.
- Deploy the application for public access.

## Project Objective

To develop an explainable machine learning-based solution that helps identify phishing URLs and makes phishing detection more understandable to users.

##Important 
The Model file would be available soon
