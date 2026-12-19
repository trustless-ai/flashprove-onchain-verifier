"""Build the HARBOR presentation locally. Only voice contacts MiniMax."""
import argparse
import math
import os
from pathlib import Path
import shutil
import subprocess
import sys

source = Path(__file__).resolve().parent
work = source / 'build' / 'work'
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('target', choices=['voice', 'deck', 'sync', 'video', 'package'])
target = parser.parse_args().target
work.mkdir(parents=True, exist_ok=True)
os.chdir(work)
for name in ['logo.jpg', 'script.txt']:
    shutil.copyfile(source / name, name)


def run(script, *args):
    subprocess.run([sys.executable, source / script, *map(str, args)], check=True)


if target == 'voice':
    if not os.getenv('MINIMAX_API_KEY'):
        sys.exit('Set MINIMAX_API_KEY for paid synthesis.')
    run('speak.py', *range(1, 9))
    sys.exit()

if target in ('sync', 'video', 'package'):
    run('sync.py')
    if target == 'sync':
        sys.exit()
else:
    shutil.copyfile(source / 'timing.json', 'timing.json')

import render

if target in ('deck', 'package'):
    for j in (1, 2):
        render.code(render.links[j]['url'], 10).save(f'qr{j}.png')
    # Select the illustrated portion of each scene before captions appear.
    scenes = [(11, (0, 280, 1920, 820)), (14, (0, 295, 1920, 682)),
              (26, (0, 283, 1920, 670)), (28, (1020, 280, 1880, 810))]
    for i, (beat, bounds) in enumerate(scenes):
        start, duration = render.m[beat][:2]
        render.frame(start + duration * .8).crop(bounds).save(f'art{i}.png')
    subprocess.run(['node', source / 'deck.mjs'], check=True)

if target in ('video', 'package'):
    Path('../assets').mkdir(exist_ok=True)
    frames = math.ceil(render.total * 24)
    split = frames // 2
    run('render.py', 0, split)
    run('render.py', split, frames)
    run('finish.py', split)

if target == 'package':
    run('package.py')
