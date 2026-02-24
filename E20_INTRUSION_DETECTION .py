# Generated from: E20_INTRUSION_DETECTION .ipynb
# Converted at: 2026-02-23T16:02:20.394Z
# Next step (optional): refactor into modules & generate tests with RunCell
# Quick start: pip install runcell

# Sample log lines 
logs = [
    "2025-10-07 12:33 login fail user=alice",
    "2025-10-07 12:34 login fail user=alice",
    "2025-10-07 12:35 login fail user=alice",
    "2025-10-07 12:36 login success user=alice",
    "2025-10-07 12:37 login fail user=bob",
    "2025-10-07 12:38 malware signature detected in file /tmp/x"
]

# Simple tokenizer: classify each line
def tokenize_logs(logs):
    tokens = []
    for line in logs:
        if "fail" in line:
            tokens.append("FAIL")
        elif "malware" in line.lower():
            tokens.append("MALWARE")
        else:
            tokens.append("SUCCESS")
    return tokens

tokens = tokenize_logs(logs)
print("Tokens:", tokens)


class DFAIntrusionDetector:
    def __init__(self):
        # DFA for "3 consecutive FAILs"
        self.state = 'q0'

    def step(self, token):
        if self.state == 'q0':
            self.state = 'q1' if token == 'FAIL' else 'q0'
        elif self.state == 'q1':
            self.state = 'q2' if token == 'FAIL' else 'q0'
        elif self.state == 'q2':
            self.state = 'q3' if token == 'FAIL' else 'q0'
        elif self.state == 'q3':
            print("🚨 Intrusion Detected: 3 consecutive FAILs")
            self.state = 'q3' if token == 'FAIL' else 'q0'

    def run(self, token_stream):
        for token in token_stream:
            # Check for malware signature as a separate pattern
            if token == "MALWARE":
                print("🚨 Intrusion Detected: Malware signature found")
            self.step(token)

detector = DFAIntrusionDetector()
detector.run(tokens)


test_logs = [
    ["FAIL", "FAIL", "FAIL"],                           # TC1: should detect intrusion
    ["FAIL", "SUCCESS", "FAIL"],                        # TC2: should NOT detect intrusion
    ["SUCCESS", "FAIL", "FAIL", "FAIL"],                # TC3: should detect intrusion
    ["MALWARE", "SUCCESS"],                             # TC4: should detect malware
    ["FAIL", "FAIL", "SUCCESS", "FAIL", "FAIL", "FAIL"], # TC5: intrusion detected at end
    ["SUCCESS", "SUCCESS", "SUCCESS"]                   # TC6: no intrusion (edge case)
]

# Run all test cases
for i, case in enumerate(test_logs, start=1):
    print(f"\n--- Test Case {i} ---")
    detector = DFAIntrusionDetector()
    detector.run(case)


from graphviz import Digraph

dfa = Digraph('DFA', format='png')
dfa.attr(rankdir='LR')

dfa.node('q0', shape='circle')
dfa.node('q1', shape='circle')
dfa.node('q2', shape='circle')
dfa.node('q3', shape='doublecircle')

dfa.edge('q0', 'q1', label='FAIL')
dfa.edge('q1', 'q2', label='FAIL')
dfa.edge('q2', 'q3', label='FAIL')
dfa.edge('q1', 'q0', label='SUCCESS')
dfa.edge('q2', 'q0', label='SUCCESS')
dfa.edge('q3', 'q0', label='SUCCESS')

dfa.render('dfa_diagram', view=True)


import tkinter as tk
print("Tkinter is ready")


import tkinter as tk
from tkinter import filedialog, scrolledtext, messagebox

class IntrusionApp:
    def __init__(self, root):
        self.root = root
        self.root.title("E20: Intrusion Detection using FA")
        self.root.geometry("700x500")
        self.root.configure(bg="#f0f4f7")

        # Title Label
        title_lbl = tk.Label(root, text="Intrusion Detection Tool",
                             font=("Helvetica", 18, "bold"), bg="#f0f4f7", fg="#333")
        title_lbl.pack(pady=10)

        # Instructions Label
        inst_lbl = tk.Label(root, text="Select a log file and click Scan to detect intrusions",
                            font=("Helvetica", 11), bg="#f0f4f7")
        inst_lbl.pack()

        # Buttons Frame
        btn_frame = tk.Frame(root, bg="#f0f4f7")
        btn_frame.pack(pady=10)

        self.browse_btn = tk.Button(btn_frame, text="Select Log File", width=18,
                                    bg="#007acc", fg="white", font=("Helvetica", 10, "bold"),
                                    command=self.load_file)
        self.browse_btn.grid(row=0, column=0, padx=10)

        self.scan_btn = tk.Button(btn_frame, text="Scan for Intrusions", width=18,
                                  bg="#28a745", fg="white", font=("Helvetica", 10, "bold"),
                                  command=self.scan_logs)
        self.scan_btn.grid(row=0, column=1, padx=10)

        self.clear_btn = tk.Button(btn_frame, text="Clear Output", width=18,
                                   bg="#dc3545", fg="white", font=("Helvetica", 10, "bold"),
                                   command=self.clear_output)
        self.clear_btn.grid(row=0, column=2, padx=10)

        # Output Box
        self.output_box = scrolledtext.ScrolledText(root, width=80, height=20,
                                                    font=("Consolas", 11))
        self.output_box.pack(padx=20, pady=20, fill="both", expand=True)

        self.logs = []

    def load_file(self):
        file_path = filedialog.askopenfilename(
            title="Open Log File",
            filetypes=[("Text Files", "*.txt"), ("All Files", "*.*")]
        )
        if file_path:
            with open(file_path, "r") as f:
                self.logs = f.readlines()
            self.output_box.insert(tk.END,
                                   f"✅ Loaded {len(self.logs)} log lines from {file_path}\n",
                                   "info")

    def tokenize_logs(self, logs):
        tokens = []
        for line in logs:
            if "fail" in line.lower():
                tokens.append("FAIL")
            elif "malware" in line.lower():
                tokens.append("MALWARE")
            else:
                tokens.append("SUCCESS")
        return tokens

    def scan_logs(self):
        if not self.logs:
            messagebox.showerror("Error", "Please load a log file first!")
            return

        tokens = self.tokenize_logs(self.logs)
        detector = DFAIntrusionDetector()  # from earlier cell

        self.output_box.insert(tk.END, "\n--- Scanning Started ---\n", "info")

        for token in tokens:
            if token == "MALWARE":
                self.output_box.insert(tk.END, "🚨 Malware Detected!\n", "alert")
            prev_state = detector.state
            detector.step(token)
            if prev_state == 'q2' and detector.state == 'q3':
                self.output_box.insert(tk.END, "🚨 3 Consecutive FAILs Detected!\n", "alert")

        self.output_box.insert(tk.END, "--- Scanning Completed ---\n", "info")

    def clear_output(self):
        self.output_box.delete("1.0", tk.END)

# Styling for colored text
root = tk.Tk()
app = IntrusionApp(root)

app.output_box.tag_config("alert", foreground="red", font=("Consolas", 11, "bold"))
app.output_box.tag_config("info", foreground="blue")

root.mainloop()




# Generate basic sample log file
basic_logs = """2025-10-07 12:33 login fail user=alice
2025-10-07 12:34 login fail user=alice
2025-10-07 12:35 login fail user=alice
2025-10-07 12:36 login success user=alice
2025-10-07 12:37 login fail user=bob
2025-10-07 12:38 malware signature detected in file /tmp/x
"""

with open("sample_logs.txt", "w") as f:
    f.write(basic_logs)

print("sample_logs.txt created successfully.")

extended_logs = """# TC1 - intrusion
login fail user=a
login fail user=a
login fail user=a

# TC2 - no intrusion
login fail user=b
login success user=b
login fail user=b

# TC3 - intrusion after success
login success user=c
login fail user=c
login fail user=c
login fail user=c

# TC4 - malware
malware signature detected

# TC5 - reset then intrusion
login fail user=d
login fail user=d
login success user=d
login fail user=d
login fail user=d
login fail user=d

# TC6 - safe case
login success user=e
login success user=e
login success user=e
"""

with open("sample_logs_extended.txt", "w") as f:
    f.write(extended_logs)

print("sample_logs_extended.txt created successfully.")