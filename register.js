document.getElementById('registerForm').addEventListener('submit', async function(e) {
  e.preventDefault();
  const username = document.getElementById('username').value;
  const password = document.getElementById('password').value;
  const email = document.getElementById('email').value;
  const role = document.getElementById('role').value;
  try {
    const res = await axios.post('/register', { username, password, email, role });
    const data = res.data;
    const msg = document.getElementById('message');
    msg.textContent = data.message || '';
    if (data && data.success) {
      msg.style.color = 'green';
      alert('สมัครสมาชิกสำเร็จ! กรุณาเข้าสู่ระบบ');
      // window.location.href = '/login'; // ถ้าต้องการ redirect
    } else {
      msg.style.color = 'red';
    }
  } catch (err) {
    const msg = document.getElementById('message');
    msg.textContent = err.response?.data?.message || (err.message || 'เกิดข้อผิดพลาด');
    msg.style.color = 'red';
  }
});
