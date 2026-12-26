import React, { useEffect, useRef } from 'react';

export default function Background() {
  const ref = useRef(null);
  useEffect(() => {
    const canvas = ref.current;
    const ctx = canvas.getContext('2d');
    let frame, w, h, dots;
    const mouse = { x: -999, y: -999 };
    const move = (e) => { mouse.x = e.clientX; mouse.y = e.clientY; };
    const leave = () => { mouse.x = -999; mouse.y = -999; };
    const size = () => {
      w = canvas.width = window.innerWidth;
      h = canvas.height = window.innerHeight;
      dots = Array.from({ length: Math.min(110, Math.round((w * h) / 14000)) }, (_, i) => ({
        x: Math.random() * w, y: Math.random() * h,
        vx: (Math.random() - 0.5) * 0.45, vy: (Math.random() - 0.5) * 0.45, hot: i % 9 === 0,
      }));
    };
    const draw = () => {
      ctx.clearRect(0, 0, w, h);
      dots.forEach((a, i) => {
        a.x = (a.x + a.vx + w) % w;
        a.y = (a.y + a.vy + h) % h;
        const dx = a.x - mouse.x;
        const dy = a.y - mouse.y;
        const near = Math.hypot(dx, dy);
        if (near < 190 && near > 1) {
          const push = (1 - near / 190) * 2.2;
          a.x += (dx / near) * push;
          a.y += (dy / near) * push;
          ctx.strokeStyle = `rgba(255,77,61,${1 - near / 190})`;
          ctx.beginPath(); ctx.moveTo(a.x, a.y); ctx.lineTo(mouse.x, mouse.y); ctx.stroke();
        }
        for (let j = i + 1; j < dots.length; j += 1) {
          const b = dots[j];
          const d = Math.hypot(a.x - b.x, a.y - b.y);
          if (d < 150) {
            ctx.strokeStyle = `rgba(${a.hot ? '255,77,61' : '140,160,185'},${(1 - d / 150) * 0.28})`;
            ctx.beginPath(); ctx.moveTo(a.x, a.y); ctx.lineTo(b.x, b.y); ctx.stroke();
          }
        }
        ctx.fillStyle = a.hot ? '#ff4d3d' : '#7f90a6';
        ctx.fillRect(a.x - 1.5, a.y - 1.5, 3, 3);
      });
      frame = requestAnimationFrame(draw);
    };
    size();
    draw();
    window.addEventListener('resize', size);
    window.addEventListener('pointermove', move);
    document.addEventListener('pointerleave', leave);
    return () => { cancelAnimationFrame(frame); window.removeEventListener('resize', size); window.removeEventListener('pointermove', move); document.removeEventListener('pointerleave', leave); };
  }, []);
  return <canvas ref={ref} className="ktc-bg" aria-hidden="true"/>;
}
