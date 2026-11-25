
const { test } = require('node:test');
const assert = require('node:assert/strict');
const request = require('supertest');
const app = require('../server');

test('Employee cannot access another employee’s claim', async () => {
  const agent = request.agent(app);

  // Log in as jdoe
  await agent.post('/login')
    .send({
      username: 'jdoe',
      password: 'password1'
    })
    .expect(302)
    .expect('Location', '/');

  // Confirm access to own claim
  await agent.get('/claim/1')
    .expect(200);

  // Attempt to access another employee's claim
  const response = await agent.get('/claim/3');

  // Verify that access is denied
  assert.equal(response.status, 403);
});

test('Unauthenticated user cannot create an expense claim', async () => {
  const response = await request(app)
    .post('/claim/new')
    .send({
      merchant: 'Test Merchant',
      amount: 100,
      note: 'Unauthenticated test claim'
    });

  assert.equal(response.status, 302);
  assert.equal(response.headers.location, '/login');
});
