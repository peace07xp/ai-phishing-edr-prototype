# ai-phishing-edr-prototype

# AI Phishing EDR Prototype

This project is a lightweight Python-based Endpoint Detection and Response (EDR) prototype developed to demonstrate how suspicious endpoint activity can be monitored and detected after interaction with phishing content.

The prototype was developed as part of the project **Mitigating AI Phishing Risks via EDR**.

## Features

- Monitors newly created processes
- Uses predefined detection rules
- Generates security alerts
- Records suspicious events in a log file
- Displays CPU and memory usage
- Includes a harmless test script for controlled detection testing

## Technologies Used

- Python 3
- psutil
- Windows 11
- VMware Workstation Pro

## Files

- `edr_monitor.py` – Main endpoint monitoring and detection program
- `test_suspicious.py` – Harmless script used to test the detection rules
- `logs/` – Stores generated security alerts

## Installation

Install the required Python library:

```bash
py -m pip install psutil
```

## Running the Prototype

Start the EDR monitor:

```bash
py edr_monitor.py
```

The program will begin monitoring newly created processes.

To run the harmless suspicious test, open a second command prompt and run:

```bash
py test_suspicious.py
```

If the predefined detection rule is triggered, the EDR prototype will generate a security alert and record the event in the log file.

## Testing

The prototype was tested using normal Windows applications and harmless simulated suspicious activity.

Normal applications tested included:

- Notepad
- Calculator
- File Explorer

The suspicious test script was executed three times and all three executions triggered the predefined detection rule.

## Disclaimer

This project is an educational prototype and is not intended to replace a commercial Endpoint Detection and Response solution. The suspicious test script is harmless and is used only to demonstrate rule-based detection in a controlled environment.

## Author

Peace Ehirim  
South East Technological University, Carlow
