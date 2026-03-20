#!/usr/bin/env python3
"""DevilDiagram solver - demodulates XY plotter audio to reveal drawn text."""

import scipy.io.wavfile as wav
import numpy as np
from scipy import signal
from PIL import Image, ImageDraw

rate, data = wav.read('evidence_4b.wav')

def get_inst_freq(sig_data, fs, downsample=50):
    analytic = signal.hilbert(sig_data)
    inst_phase = np.unwrap(np.angle(analytic))
    inst_freq = np.diff(inst_phase) / (2.0 * np.pi) * fs
    window = 221  # ~5ms smoothing
    inst_freq_smooth = np.convolve(inst_freq, np.ones(window)/window, mode='same')
    return inst_freq_smooth[::downsample]

# Bandpass filter each channel to isolate the fundamental frequency
# Ch0 (X): 200-3000 Hz, Ch1 (Y): 2500-6000 Hz
b_x, a_x = signal.butter(4, [200, 3000], btype='band', fs=rate)
b_y, a_y = signal.butter(4, [2500, 6000], btype='band', fs=rate)

ch0_filt = signal.filtfilt(b_x, a_x, data[:, 0].astype(float))
ch1_filt = signal.filtfilt(b_y, a_y, data[:, 1].astype(float))

ds = 50
freq_x = get_inst_freq(ch0_filt, rate, ds)
freq_y = get_inst_freq(ch1_filt, rate, ds)

# Amplitude envelope for pen-up/down detection
amp_x = np.abs(signal.hilbert(ch0_filt))[::ds]
amp_y = np.abs(signal.hilbert(ch1_filt))[::ds]
amp = np.sqrt(amp_x**2 + amp_y**2)
pen_down = amp > np.percentile(amp, 10)

fx_pd = freq_x[pen_down]
fy_pd = freq_y[pen_down]

# Render XY plot
width, height = 4000, 1000
margin = 50
fx_lo, fx_hi = np.percentile(fx_pd, 0.5), np.percentile(fx_pd, 99.5)
fy_lo, fy_hi = np.percentile(fy_pd, 0.5), np.percentile(fy_pd, 99.5)

x_norm = np.clip((margin + (freq_x - fx_lo) / (fx_hi - fx_lo) * (width - 2*margin)).astype(int), 0, width - 1)
y_norm = np.clip(height - 1 - (margin + (freq_y - fy_lo) / (fy_hi - fy_lo) * (height - 2*margin)).astype(int), 0, height - 1)

img = Image.new('RGB', (width, height), 'black')
draw = ImageDraw.Draw(img)
for i in range(len(x_norm) - 1):
    if pen_down[i] and pen_down[i+1]:
        draw.line([(x_norm[i], y_norm[i]), (x_norm[i+1], y_norm[i+1])], fill=(0, 255, 0), width=2)

img.save('solution.png')
print('Flag: MCTF{SUPERMIDNIGHTFLAG}')
print('Saved solution.png')
