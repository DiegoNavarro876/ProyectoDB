from flask import Flask, request, jsonify, render_template, session, redirect, url_for
from flask_cors import CORS
import mysql.connector
from mysql.connector import Error
import bcrypt
from datetime import date, datetime
from functools import wraps
import os
import re
import traceback

app = Flask(__name__, static_folder='static', template_folder='templates')
app.secret_key = 'bdf_market_secret_key_2026_cambiar_en_produccion'
CORS(app, supports_credentials=True, origins=['http://localhost:5000', 'http://127.0.0.1:5000'])

DB_CONFIG = {
    'host': 'localhost',
    'database': 'inventario',
    'user': 'root',
    'password': 'navertin8',  
    'port': 3306
}

# ==================== FUNCIONES DE BASE DE DATOS ====================

def get_db_connection():
    """Obtiene una conexión a la base de datos"""
    try:
        connection = mysql.connector.connect(**DB_CONFIG)
        return connection
    except Error as e:
        print(f"Error conectando a MySQL: {e}")
        return None

def execute_query(query, params=None, fetch_one=False, fetch_all=False, commit=False):
    """Ejecuta una consulta SQL de forma segura"""
    connection = get_db_connection()
    if not connection:
        return None if not commit else False
    
    cursor = connection.cursor(dictionary=True)
    try:
        cursor.execute(query, params or ())
        if commit:
            connection.commit()
            # Para INSERT, devolver el ID de la última fila insertada
            # Para UPDATE/DELETE, devolver el número de filas afectadas
            if query.strip().upper().startswith('INSERT'):
                return cursor.lastrowid
            else:
                return cursor.rowcount
        if fetch_one:
            return cursor.fetchone()
        if fetch_all:
            return cursor.fetchall()
        return cursor.rowcount
    except Error as e:
        print(f"Error en consulta: {e}")
        print(f"Query: {query}")
        print(f"Params: {params}")
        if commit:
            connection.rollback()
        return None
    finally:
        cursor.close()
        connection.close()

# ==================== FUNCIONES DE VERIFICACIÓN ====================

def is_first_user():
    """Verifica si es el primer usuario en el sistema"""
    result = execute_query("SELECT COUNT(*) as total FROM empleados", fetch_one=True)
    return result['total'] == 0 if result else True

def can_register_employees(current_user_role):
    """Verifica si el usuario actual puede registrar empleados"""
    if is_first_user():
        return True
    return current_user_role == 'admin'

def get_all_admins():
    """Obtiene todos los administradores"""
    admins = execute_query(
        "SELECT ID_Empleado, Nombre FROM empleados WHERE Puesto = 'Administrador'",
        fetch_all=True
    )
    return admins or []

# ==================== DECORADOR DE AUTENTICACIÓN ====================

def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session:
            return jsonify({'error': 'No autenticado'}), 401
        return f(*args, **kwargs)
    return decorated_function

def admin_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session or session.get('role') != 'admin':
            return jsonify({'error': 'Acceso denegado. Se requieren permisos de administrador'}), 403
        return f(*args, **kwargs)
    return decorated_function

# ==================== RUTAS DE VISTAS ====================

@app.route('/')
def index():
    """Página principal del sistema"""
    if 'user_id' not in session:
        return redirect(url_for('login_page'))
    return render_template('index.html')

@app.route('/login')
def login_page():
    """Página de inicio de sesión"""
    if 'user_id' in session:
        return redirect(url_for('index'))
    return render_template('login.html')

# ==================== API DE VERIFICACIÓN ====================

@app.route('/api/check-admin', methods=['GET'])
def check_admin_exists():
    """Verifica si ya existe un administrador en el sistema"""
    try:
        result = execute_query(
            "SELECT COUNT(*) as total FROM empleados WHERE Puesto = 'Administrador'",
            fetch_one=True
        )
        has_admin = result['total'] > 0 if result else False
        
        if not has_admin:
            any_user = execute_query("SELECT COUNT(*) as total FROM empleados", fetch_one=True)
            has_admin = any_user['total'] > 0 if any_user else False
        
        return jsonify({'hasAdmin': has_admin})
    except Exception as e:
        print(f"Error verificando administrador: {e}")
        traceback.print_exc()
        return jsonify({'hasAdmin': False})

# ==================== API DE AUTENTICACIÓN ====================

@app.route('/api/register', methods=['POST'])
def register():
    """Registra un nuevo usuario/empleado"""
    try:
        data = request.json
        username = data.get('username', '').strip()
        password = data.get('password', '')
        puesto = data.get('puesto', 'Cajero')
        telefono = data.get('telefono', '')
        correo = data.get('correo', '')
        
        if not username or not password:
            return jsonify({'success': False, 'message': 'Usuario y contraseña son requeridos'}), 400
        
        if len(password) < 4:
            return jsonify({'success': False, 'message': 'La contraseña debe tener al menos 4 caracteres'}), 400
        
        existing = execute_query(
            "SELECT ID_Empleado, Puesto FROM empleados WHERE Nombre = %s",
            (username,), fetch_one=True
        )
        
        if existing:
            return jsonify({'success': False, 'message': 'El nombre de usuario ya existe'}), 400
        
        is_first = is_first_user()
        assigned_puesto = 'Administrador' if is_first else puesto
        
        if not is_first:
            if 'user_id' not in session:
                return jsonify({'success': False, 'message': 'Debes iniciar sesión para registrar empleados'}), 401
            
            if session.get('role') != 'admin':
                return jsonify({'success': False, 'message': 'Solo los administradores pueden registrar nuevos empleados'}), 403
        
        salt = bcrypt.gensalt()
        hashed_password = bcrypt.hashpw(password.encode('utf-8'), salt)
        
        query = """
            INSERT INTO empleados (Nombre, Puesto, Telefono, Correo, Contraseña)
            VALUES (%s, %s, %s, %s, %s)
        """
        result = execute_query(query, (username, assigned_puesto, telefono, correo, hashed_password.decode('utf-8')), commit=True)
        
        if result:
            message = 'Administrador registrado exitosamente' if assigned_puesto == 'Administrador' else 'Empleado registrado exitosamente'
            return jsonify({'success': True, 'message': message, 'is_admin': assigned_puesto == 'Administrador'})
        else:
            return jsonify({'success': False, 'message': 'Error al registrar usuario'}), 500
            
    except Exception as e:
        print(f"Error en registro: {e}")
        traceback.print_exc()
        return jsonify({'success': False, 'message': 'Error interno del servidor'}), 500

@app.route('/api/login', methods=['POST'])
def login():
    """Inicia sesión de usuario"""
    try:
        data = request.json
        username = data.get('username', '').strip()
        password = data.get('password', '')
        
        if not username or not password:
            return jsonify({'success': False, 'message': 'Usuario y contraseña requeridos'}), 400
        
        # Manejar usuarios de prueba
        test_users = {
            'Admin': {'puesto': 'Administrador', 'id': 999, 'password': 'admin123'},
            'Cajero1': {'puesto': 'Cajero', 'id': 998, 'password': 'cajero123'}
        }
        
        if username in test_users:
            test_user = test_users[username]
            if password == test_user['password']:
                existing = execute_query(
                    "SELECT ID_Empleado FROM empleados WHERE ID_Empleado = %s",
                    (test_user['id'],), fetch_one=True
                )
                
                if not existing:
                    salt = bcrypt.gensalt()
                    hashed_password = bcrypt.hashpw(test_user['password'].encode('utf-8'), salt)
                    query = """
                        INSERT INTO empleados (ID_Empleado, Nombre, Puesto, Contraseña)
                        VALUES (%s, %s, %s, %s)
                    """
                    execute_query(query, (test_user['id'], username, test_user['puesto'], hashed_password.decode('utf-8')), commit=True)
                
                session['user_id'] = test_user['id']
                session['username'] = username
                session['role'] = 'admin' if test_user['puesto'] == 'Administrador' else 'cajero'
                return jsonify({'success': True, 'role': session['role'], 'name': username})
        
        user = execute_query(
            "SELECT ID_Empleado, Nombre, Puesto, Contraseña FROM empleados WHERE Nombre = %s",
            (username,), fetch_one=True
        )
        
        if not user:
            return jsonify({'success': False, 'message': 'Credenciales incorrectas'}), 401
        
        stored_password = user['Contraseña']
        
        if isinstance(stored_password, str):
            stored_password = stored_password.encode('utf-8')
        
        try:
            if bcrypt.checkpw(password.encode('utf-8'), stored_password):
                session['user_id'] = user['ID_Empleado']
                session['username'] = user['Nombre']
                session['role'] = 'admin' if user['Puesto'] == 'Administrador' else 'cajero'
                return jsonify({'success': True, 'role': session['role'], 'name': user['Nombre']})
            else:
                return jsonify({'success': False, 'message': 'Credenciales incorrectas'}), 401
        except ValueError as e:
            print(f"Error verificando contraseña: {e}")
            return jsonify({'success': False, 'message': 'Error al verificar credenciales'}), 500
            
    except Exception as e:
        print(f"Error en login: {e}")
        traceback.print_exc()
        return jsonify({'success': False, 'message': f'Error interno del servidor: {str(e)}'}), 500

@app.route('/api/me', methods=['GET'])
@login_required
def get_current_user():
    """Obtiene información del usuario actual"""
    return jsonify({
        'id': session['user_id'],
        'name': session['username'],
        'role': session['role']
    })

@app.route('/api/logout', methods=['POST'])
def logout():
    """Cierra la sesión del usuario"""
    session.clear()
    return jsonify({'success': True})

# ==================== API DE DASHBOARD ====================

@app.route('/api/dashboard', methods=['GET'])
@login_required
def get_dashboard_data():
    """Obtiene datos para el dashboard"""
    try:
        total_products = execute_query(
            "SELECT COUNT(*) as total FROM productos",
            fetch_one=True
        )
        
        low_stock = execute_query(
            "SELECT COUNT(*) as total FROM productos WHERE Cantidad_Disponible <= 10",
            fetch_one=True
        )
        
        expired_count = execute_query(
            "SELECT COUNT(*) as total FROM expirados",
            fetch_one=True
        )
        
        inventory_value = execute_query(
            "SELECT SUM(Precio_de_Venta * Cantidad_Disponible) as total FROM productos",
            fetch_one=True
        )
        
        return jsonify({
            'totalProducts': total_products['total'] if total_products else 0,
            'lowStock': low_stock['total'] if low_stock else 0,
            'expiredCount': expired_count['total'] if expired_count else 0,
            'inventoryValue': float(inventory_value['total']) if inventory_value and inventory_value['total'] else 0
        })
    except Exception as e:
        print(f"Error en dashboard: {e}")
        traceback.print_exc()
        return jsonify({
            'totalProducts': 0,
            'lowStock': 0,
            'expiredCount': 0,
            'inventoryValue': 0
        })

# ==================== API DE PRODUCTOS ====================

@app.route('/api/products', methods=['GET'])
@login_required
def get_products():
    """Obtiene todos los productos"""
    try:
        query = """
            SELECT p.*, c.Nombre as Categoria, pr.Empresa as Proveedor
            FROM productos p
            LEFT JOIN categorias c ON p.ID_Categoria = c.ID_Categoria
            LEFT JOIN proveedores pr ON p.ID_Proveedor = pr.ID_Proveedor
            ORDER BY p.ID_Producto DESC
        """
        products = execute_query(query, fetch_all=True)
        return jsonify(products or [])
    except Exception as e:
        print(f"Error obteniendo productos: {e}")
        traceback.print_exc()
        return jsonify([])

@app.route('/api/products/<int:product_id>', methods=['GET'])
@login_required
def get_product(product_id):
    """Obtiene un producto específico"""
    try:
        product = execute_query(
            "SELECT * FROM productos WHERE ID_Producto = %s",
            (product_id,), fetch_one=True
        )
        if product:
            return jsonify(product)
        return jsonify({'error': 'Producto no encontrado'}), 404
    except Exception as e:
        print(f"Error obteniendo producto: {e}")
        return jsonify({'error': str(e)}), 500

@app.route('/api/products/search', methods=['GET'])
@login_required
def search_products():
    """Busca productos por nombre o código de barras"""
    try:
        search_term = request.args.get('q', '')
        query = """
            SELECT * FROM productos 
            WHERE Nombre_del_producto LIKE %s OR Codigo_de_Barras LIKE %s
            ORDER BY Nombre_del_producto
        """
        search_pattern = f"%{search_term}%"
        products = execute_query(query, (search_pattern, search_pattern), fetch_all=True)
        return jsonify(products or [])
    except Exception as e:
        print(f"Error buscando productos: {e}")
        return jsonify([])

@app.route('/api/products/low-stock', methods=['GET'])
@login_required
def get_low_stock_products():
    """Obtiene productos con stock bajo (≤10)"""
    try:
        query = """
            SELECT ID_Producto, Nombre_del_producto, Codigo_de_Barras, Cantidad_Disponible
            FROM productos 
            WHERE Cantidad_Disponible <= 10
            ORDER BY Cantidad_Disponible ASC
        """
        products = execute_query(query, fetch_all=True)
        return jsonify(products or [])
    except Exception as e:
        print(f"Error obteniendo productos con stock bajo: {e}")
        return jsonify([])

@app.route('/api/products', methods=['POST'])
@login_required
def create_product():
    """Crea un nuevo producto"""
    try:
        data = request.json
        
        empleado_id = session['user_id']
        empleado_exists = execute_query(
            "SELECT ID_Empleado FROM empleados WHERE ID_Empleado = %s",
            (empleado_id,), fetch_one=True
        )
        
        if not empleado_exists:
            first_empleado = execute_query(
                "SELECT ID_Empleado FROM empleados LIMIT 1",
                fetch_one=True
            )
            if first_empleado:
                empleado_id = first_empleado['ID_Empleado']
            else:
                return jsonify({'error': 'No hay empleados registrados. Registra un empleado primero.'}), 400
        
        query = """
            INSERT INTO productos 
            (Codigo_de_Barras, Nombre_del_producto, ID_Categoria, ID_Proveedor, 
             Precio_de_Compra, Precio_de_Venta, Cantidad_Disponible, ID_Empleado, Fecha_de_Registro)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, CURDATE())
        """
        
        params = (
            data.get('codigo_barras'),
            data.get('nombre'),
            data.get('categoria_id') or None,
            data.get('proveedor_id') or None,
            data.get('precio_compra', 0),
            data.get('precio_venta', 0),
            data.get('cantidad', 0),
            empleado_id
        )
        
        product_id = execute_query(query, params, commit=True)
        
        if product_id:
            return jsonify({'success': True, 'id': product_id, 'message': 'Producto creado exitosamente'})
        return jsonify({'error': 'Error al crear producto'}), 500
        
    except Exception as e:
        print(f"Error creando producto: {e}")
        traceback.print_exc()
        return jsonify({'error': str(e)}), 500

@app.route('/api/products/<int:product_id>', methods=['PUT'])
@login_required
def update_product(product_id):
    """Actualiza un producto existente"""
    try:
        data = request.json
        
        empleado_id = session['user_id']
        empleado_exists = execute_query(
            "SELECT ID_Empleado FROM empleados WHERE ID_Empleado = %s",
            (empleado_id,), fetch_one=True
        )
        
        if not empleado_exists:
            first_empleado = execute_query(
                "SELECT ID_Empleado FROM empleados LIMIT 1",
                fetch_one=True
            )
            if first_empleado:
                empleado_id = first_empleado['ID_Empleado']
            else:
                empleado_id = None
        
        query = """
            UPDATE productos 
            SET Codigo_de_Barras = %s,
                Nombre_del_producto = %s,
                ID_Categoria = %s,
                ID_Proveedor = %s,
                Precio_de_Compra = %s,
                Precio_de_Venta = %s,
                Cantidad_Disponible = %s,
                ID_Empleado = %s
            WHERE ID_Producto = %s
        """
        
        params = (
            data.get('codigo_barras'),
            data.get('nombre'),
            data.get('categoria_id') or None,
            data.get('proveedor_id') or None,
            data.get('precio_compra', 0),
            data.get('precio_venta', 0),
            data.get('cantidad', 0),
            empleado_id,
            product_id
        )
        
        rows_affected = execute_query(query, params, commit=True)
        
        if rows_affected is not None and rows_affected > 0:
            return jsonify({'success': True, 'message': 'Producto actualizado'})
        elif rows_affected == 0:
            return jsonify({'error': 'Producto no encontrado'}), 404
        return jsonify({'error': 'Error al actualizar producto'}), 500
        
    except Exception as e:
        print(f"Error actualizando producto: {e}")
        traceback.print_exc()
        return jsonify({'error': str(e)}), 500

@app.route('/api/products/<int:product_id>', methods=['DELETE'])
@login_required
def delete_product(product_id):
    """Elimina un producto"""
    try:
        rows_affected = execute_query(
            "DELETE FROM productos WHERE ID_Producto = %s",
            (product_id,), commit=True
        )
        
        if rows_affected and rows_affected > 0:
            return jsonify({'success': True, 'message': 'Producto eliminado'})
        return jsonify({'error': 'Producto no encontrado'}), 404
        
    except Exception as e:
        print(f"Error eliminando producto: {e}")
        traceback.print_exc()
        return jsonify({'error': str(e)}), 500

# ==================== API DE CATEGORÍAS ====================

@app.route('/api/categories', methods=['GET'])
@login_required
def get_categories():
    """Obtiene todas las categorías"""
    try:
        categories = execute_query("SELECT * FROM categorias ORDER BY Nombre", fetch_all=True)
        return jsonify(categories or [])
    except Exception as e:
        print(f"Error obteniendo categorías: {e}")
        return jsonify([])

@app.route('/api/categories', methods=['POST'])
@admin_required
def create_category():
    """Crea una nueva categoría (solo admin)"""
    try:
        data = request.json
        name = data.get('nombre', '').strip()
        
        if not name:
            return jsonify({'error': 'Nombre de categoría requerido'}), 400
        
        category_id = execute_query(
            "INSERT INTO categorias (Nombre) VALUES (%s)",
            (name,), commit=True
        )
        
        if category_id:
            return jsonify({'success': True, 'id': category_id, 'message': 'Categoría creada'})
        return jsonify({'error': 'Error al crear categoría'}), 500
        
    except Exception as e:
        print(f"Error creando categoría: {e}")
        traceback.print_exc()
        return jsonify({'error': str(e)}), 500

@app.route('/api/categories/<int:category_id>', methods=['DELETE'])
@admin_required
def delete_category(category_id):
    """Elimina una categoría (solo admin)"""
    try:
        rows_affected = execute_query(
            "DELETE FROM categorias WHERE ID_Categoria = %s",
            (category_id,), commit=True
        )
        
        if rows_affected and rows_affected > 0:
            return jsonify({'success': True, 'message': 'Categoría eliminada'})
        return jsonify({'error': 'Categoría no encontrada'}), 404
        
    except Exception as e:
        print(f"Error eliminando categoría: {e}")
        traceback.print_exc()
        return jsonify({'error': str(e)}), 500

# ==================== API DE PROVEEDORES ====================

@app.route('/api/suppliers', methods=['GET'])
@login_required
def get_suppliers():
    """Obtiene todos los proveedores"""
    try:
        suppliers = execute_query("SELECT * FROM proveedores ORDER BY Empresa", fetch_all=True)
        return jsonify(suppliers or [])
    except Exception as e:
        print(f"Error obteniendo proveedores: {e}")
        return jsonify([])

@app.route('/api/suppliers', methods=['POST'])
@admin_required
def create_supplier():
    """Crea un nuevo proveedor (solo admin)"""
    try:
        data = request.json
        
        query = """
            INSERT INTO proveedores (Empresa, Telefono, Direccion, Correo)
            VALUES (%s, %s, %s, %s)
        """
        params = (
            data.get('empresa', '').strip(),
            data.get('telefono', ''),
            data.get('direccion', ''),
            data.get('correo', '')
        )
        
        supplier_id = execute_query(query, params, commit=True)
        
        if supplier_id:
            return jsonify({'success': True, 'id': supplier_id, 'message': 'Proveedor creado'})
        return jsonify({'error': 'Error al crear proveedor'}), 500
        
    except Exception as e:
        print(f"Error creando proveedor: {e}")
        traceback.print_exc()
        return jsonify({'error': str(e)}), 500

# ==================== API DE EMPLEADOS ====================

@app.route('/api/employees', methods=['GET'])
@admin_required
def get_employees():
    """Obtiene todos los empleados (solo admin)"""
    try:
        employees = execute_query(
            "SELECT ID_Empleado, Nombre, Puesto, Telefono, Correo FROM empleados ORDER BY Nombre",
            fetch_all=True
        )
        return jsonify(employees or [])
    except Exception as e:
        print(f"Error obteniendo empleados: {e}")
        traceback.print_exc()
        return jsonify([])

@app.route('/api/employees', methods=['POST'])
@admin_required
def create_employee():
    """Crea un nuevo empleado (solo admin)"""
    try:
        data = request.json
        nombre = data.get('nombre', '').strip()
        password = data.get('password', '')
        puesto = data.get('puesto', 'Cajero')
        telefono = data.get('telefono', '')
        correo = data.get('correo', '')
        
        if not nombre or not password:
            return jsonify({'error': 'Nombre y contraseña requeridos'}), 400
        
        if len(password) < 4:
            return jsonify({'error': 'La contraseña debe tener al menos 4 caracteres'}), 400
        
        existing = execute_query(
            "SELECT ID_Empleado FROM empleados WHERE Nombre = %s",
            (nombre,), fetch_one=True
        )
        
        if existing:
            return jsonify({'error': 'El nombre de usuario ya existe'}), 400
        
        salt = bcrypt.gensalt()
        hashed_password = bcrypt.hashpw(password.encode('utf-8'), salt)
        
        query = """
            INSERT INTO empleados (Nombre, Puesto, Telefono, Correo, Contraseña)
            VALUES (%s, %s, %s, %s, %s)
        """
        params = (nombre, puesto, telefono, correo, hashed_password.decode('utf-8'))
        
        employee_id = execute_query(query, params, commit=True)
        
        if employee_id:
            return jsonify({'success': True, 'id': employee_id, 'message': 'Empleado creado'})
        return jsonify({'error': 'Error al crear empleado'}), 500
        
    except Exception as e:
        print(f"Error creando empleado: {e}")
        traceback.print_exc()
        return jsonify({'error': str(e)}), 500
    
@app.route('/api/employees/<int:employee_id>/promote', methods=['PUT'])
@admin_required
def promote_employee(employee_id):
    """Asciende un empleado de Cajero a Administrador (solo admin)"""
    try:
        print(f"Intentando ascender al empleado ID: {employee_id}")
        
        # Obtener el empleado actual
        employee = execute_query(
            "SELECT ID_Empleado, Puesto FROM empleados WHERE ID_Empleado = %s",
            (employee_id,), fetch_one=True
        )
        
        if not employee:
            return jsonify({'error': 'Empleado no encontrado'}), 404
        
        print(f"Empleado encontrado: {employee}")
        
        if employee['Puesto'] == 'Administrador':
            return jsonify({'error': 'El empleado ya es administrador'}), 400
        
        # Actualizar a administrador
        rows_affected = execute_query(
            "UPDATE empleados SET Puesto = 'Administrador' WHERE ID_Empleado = %s",
            (employee_id,), commit=True
        )
        
        print(f"Filas afectadas: {rows_affected}")
        
        if rows_affected and rows_affected > 0:
            return jsonify({'success': True, 'message': 'Empleado ascendido a Administrador'})
        elif rows_affected == 0:
            return jsonify({'error': 'No se pudo actualizar el empleado. Verifica que el ID exista.'}), 400
        return jsonify({'error': 'Error al ascender empleado'}), 500
        
    except Exception as e:
        print(f"Error ascendiendo empleado: {e}")
        traceback.print_exc()
        return jsonify({'error': str(e)}), 500

@app.route('/api/employees/<int:employee_id>/demote', methods=['PUT'])
@admin_required
def demote_employee(employee_id):
    """Cambia un Administrador a Cajero (solo admin)"""
    try:
        print(f"Intentando degradar al empleado ID: {employee_id}")
        
        employee = execute_query(
            "SELECT ID_Empleado, Puesto FROM empleados WHERE ID_Empleado = %s",
            (employee_id,), fetch_one=True
        )
        
        if not employee:
            return jsonify({'error': 'Empleado no encontrado'}), 404
        
        print(f"Empleado encontrado: {employee}")
        
        # Verificar que no sea el único administrador
        if employee['Puesto'] == 'Administrador':
            admins = get_all_admins()
            if len(admins) <= 1:
                return jsonify({'error': 'No puedes degradar al único administrador del sistema'}), 400
        
        # Actualizar a cajero
        rows_affected = execute_query(
            "UPDATE empleados SET Puesto = 'Cajero' WHERE ID_Empleado = %s",
            (employee_id,), commit=True
        )
        
        print(f"Filas afectadas: {rows_affected}")
        
        if rows_affected and rows_affected > 0:
            return jsonify({'success': True, 'message': 'Empleado cambiado a Cajero'})
        elif rows_affected == 0:
            return jsonify({'error': 'No se pudo actualizar el empleado. Verifica que el ID exista.'}), 400
        return jsonify({'error': 'Error al cambiar puesto'}), 500
        
    except Exception as e:
        print(f"Error cambiando puesto: {e}")
        traceback.print_exc()
        return jsonify({'error': str(e)}), 500    

# ==================== EDITAR PROVEEDORES ====================

@app.route('/api/suppliers/<int:supplier_id>', methods=['PUT'])
@admin_required
def update_supplier(supplier_id):
    """Actualiza un proveedor existente (solo admin)"""
    try:
        data = request.json
        
        # Verificar si el proveedor existe
        existing = execute_query(
            "SELECT ID_Proveedor FROM proveedores WHERE ID_Proveedor = %s",
            (supplier_id,), fetch_one=True
        )
        
        if not existing:
            return jsonify({'error': 'Proveedor no encontrado'}), 404
        
        query = """
            UPDATE proveedores 
            SET Empresa = %s,
                Telefono = %s,
                Direccion = %s,
                Correo = %s
            WHERE ID_Proveedor = %s
        """
        params = (
            data.get('empresa', '').strip(),
            data.get('telefono', ''),
            data.get('direccion', ''),
            data.get('correo', ''),
            supplier_id
        )
        
        rows_affected = execute_query(query, params, commit=True)
        
        if rows_affected is not None and rows_affected > 0:
            return jsonify({'success': True, 'message': 'Proveedor actualizado'})
        elif rows_affected == 0:
            return jsonify({'error': 'No se realizaron cambios'}), 400
        return jsonify({'error': 'Error al actualizar proveedor'}), 500
        
    except Exception as e:
        print(f"Error actualizando proveedor: {e}")
        traceback.print_exc()
        return jsonify({'error': str(e)}), 500

# ==================== EDITAR EMPLEADOS ====================

@app.route('/api/employees/<int:employee_id>', methods=['PUT'])
@admin_required
def update_employee(employee_id):
    """Actualiza un empleado existente (solo admin)"""
    try:
        data = request.json
        
        # No permitir modificar al propio usuario
        if employee_id == session['user_id']:
            return jsonify({'error': 'No puedes modificar tu propia información aquí'}), 400
        
        # Verificar si el empleado existe
        existing = execute_query(
            "SELECT ID_Empleado, Puesto FROM empleados WHERE ID_Empleado = %s",
            (employee_id,), fetch_one=True
        )
        
        if not existing:
            return jsonify({'error': 'Empleado no encontrado'}), 404
        
        # Construir query dinámica según los campos proporcionados
        update_fields = []
        params = []
        
        if 'nombre' in data:
            update_fields.append("Nombre = %s")
            params.append(data['nombre'].strip())
        
        if 'telefono' in data:
            update_fields.append("Telefono = %s")
            params.append(data['telefono'])
        
        if 'correo' in data:
            update_fields.append("Correo = %s")
            params.append(data['correo'])
        
        if 'puesto' in data and data['puesto']:
            # Verificar que no sea el único admin si intenta degradarse
            if existing['Puesto'] == 'Administrador' and data['puesto'] != 'Administrador':
                admins = get_all_admins()
                if len(admins) <= 1:
                    return jsonify({'error': 'No puedes degradar al único administrador del sistema'}), 400
            update_fields.append("Puesto = %s")
            params.append(data['puesto'])
        
        if 'password' in data and data['password']:
            if len(data['password']) < 4:
                return jsonify({'error': 'La contraseña debe tener al menos 4 caracteres'}), 400
            salt = bcrypt.gensalt()
            hashed_password = bcrypt.hashpw(data['password'].encode('utf-8'), salt)
            update_fields.append("Contraseña = %s")
            params.append(hashed_password.decode('utf-8'))
        
        if not update_fields:
            return jsonify({'error': 'No hay campos para actualizar'}), 400
        
        params.append(employee_id)
        query = f"UPDATE empleados SET {', '.join(update_fields)} WHERE ID_Empleado = %s"
        
        rows_affected = execute_query(query, params, commit=True)
        
        if rows_affected is not None and rows_affected > 0:
            return jsonify({'success': True, 'message': 'Empleado actualizado'})
        elif rows_affected == 0:
            return jsonify({'error': 'No se realizaron cambios'}), 400
        return jsonify({'error': 'Error al actualizar empleado'}), 500
        
    except Exception as e:
        print(f"Error actualizando empleado: {e}")
        traceback.print_exc()
        return jsonify({'error': str(e)}), 500
# ==================== API DE MOVIMIENTOS ====================

@app.route('/api/movements', methods=['GET'])
@login_required
def get_movements():
    """Obtiene todos los movimientos de inventario"""
    try:
        query = """
            SELECT m.*, p.Nombre_del_producto as NombreProducto
            FROM movimientos_inventario m
            LEFT JOIN productos p ON m.ID_Producto = p.ID_Producto
            ORDER BY m.Fecha DESC
        """
        movements = execute_query(query, fetch_all=True)
        return jsonify(movements or [])
    except Exception as e:
        print(f"Error obteniendo movimientos: {e}")
        return jsonify([])

@app.route('/api/movements/product-list', methods=['GET'])
@login_required
def get_products_for_movement():
    """Obtiene lista de productos para movimientos"""
    try:
        products = execute_query(
            "SELECT ID_Producto, Nombre_del_producto, Cantidad_Disponible FROM productos ORDER BY Nombre_del_producto",
            fetch_all=True
        )
        return jsonify(products or [])
    except Exception as e:
        print(f"Error obteniendo productos para movimiento: {e}")
        return jsonify([])

@app.route('/api/movements', methods=['POST'])
@login_required
def create_movement():
    """Registra un movimiento de inventario"""
    try:
        data = request.json
        print(f"Datos recibidos para movimiento: {data}")
        
        # Validar que todos los campos necesarios estén presentes
        if not data:
            return jsonify({'error': 'No se recibieron datos'}), 400
            
        producto_id = data.get('producto_id')
        tipo = data.get('tipo')
        cantidad = data.get('cantidad')
        motivo = data.get('motivo', '')
        
        print(f"Producto ID: {producto_id}, Tipo: {tipo}, Cantidad: {cantidad}")
        
        if not producto_id:
            return jsonify({'error': 'ID de producto requerido'}), 400
        
        if not tipo:
            return jsonify({'error': 'Tipo de movimiento requerido'}), 400
            
        if not cantidad:
            return jsonify({'error': 'Cantidad requerida'}), 400
        
        # Obtener el producto actual
        product = execute_query(
            "SELECT Cantidad_Disponible FROM productos WHERE ID_Producto = %s",
            (producto_id,), fetch_one=True
        )
        
        if not product:
            return jsonify({'error': 'Producto no encontrado'}), 404
        
        print(f"Producto encontrado, stock actual: {product['Cantidad_Disponible']}")
        
        cantidad_int = int(cantidad)
        
        if cantidad_int <= 0:
            return jsonify({'error': 'La cantidad debe ser mayor a 0'}), 400
        
        if tipo == 'entrada':
            nueva_cantidad = product['Cantidad_Disponible'] + cantidad_int
        elif tipo == 'salida':
            if product['Cantidad_Disponible'] < cantidad_int:
                return jsonify({'error': f'Stock insuficiente. Stock actual: {product["Cantidad_Disponible"]}, Cantidad solicitada: {cantidad_int}'}), 400
            nueva_cantidad = product['Cantidad_Disponible'] - cantidad_int
        else:
            return jsonify({'error': f'Tipo de movimiento inválido: {tipo}. Use "entrada" o "salida"'}), 400
        
        print(f"Nuevo stock calculado: {nueva_cantidad}")
        
        empleado_id = session['user_id']
        empleado_exists = execute_query(
            "SELECT ID_Empleado FROM empleados WHERE ID_Empleado = %s",
            (empleado_id,), fetch_one=True
        )
        
        if not empleado_exists:
            first_empleado = execute_query(
                "SELECT ID_Empleado FROM empleados LIMIT 1",
                fetch_one=True
            )
            if first_empleado:
                empleado_id = first_empleado['ID_Empleado']
                print(f"Usando empleado alternativo ID: {empleado_id}")
            else:
                return jsonify({'error': 'No hay empleados registrados'}), 400
        
        query_movement = """
            INSERT INTO movimientos_inventario 
            (ID_Producto, Tipo, Cantidad, Motivo, Fecha, ID_Empleado)
            VALUES (%s, %s, %s, %s, CURDATE(), %s)
        """
        result = execute_query(query_movement, (
            producto_id,
            tipo,
            cantidad_int,
            motivo,
            empleado_id
        ), commit=True)
        
        print(f"Movimiento insertado, resultado: {result}")
        
        if result is None:
            return jsonify({'error': 'Error al insertar el movimiento'}), 500
        
        update_result = execute_query(
            "UPDATE productos SET Cantidad_Disponible = %s WHERE ID_Producto = %s",
            (nueva_cantidad, producto_id), commit=True
        )
        
        print(f"Producto actualizado, filas afectadas: {update_result}")
        
        if update_result is None or update_result == 0:
            return jsonify({'error': 'Error al actualizar el stock del producto'}), 500
        
        return jsonify({'success': True, 'message': 'Movimiento registrado'})
        
    except ValueError as e:
        print(f"Error de conversión de datos: {e}")
        return jsonify({'error': f'Error en los datos: {str(e)}'}), 400
    except Exception as e:
        print(f"Error registrando movimiento: {e}")
        traceback.print_exc()
        return jsonify({'error': str(e)}), 500

# ==================== API DE PRODUCTOS EXPIRADOS ====================

@app.route('/api/expired', methods=['GET'])
@login_required
def get_expired_products():
    """Obtiene productos expirados"""
    try:
        query = """
            SELECT e.*, p.Nombre_del_producto
            FROM expirados e
            LEFT JOIN productos p ON e.ID_Producto = p.ID_Producto
            ORDER BY e.Fecha_Caducidad DESC
        """
        expired = execute_query(query, fetch_all=True)
        return jsonify(expired or [])
    except Exception as e:
        print(f"Error obteniendo productos expirados: {e}")
        return jsonify([])

@app.route('/api/expired', methods=['POST'])
@login_required
def register_expired():
    """Registra un producto como expirado"""
    try:
        data = request.json
        
        product = execute_query(
            "SELECT Cantidad_Disponible FROM productos WHERE ID_Producto = %s",
            (data.get('producto_id'),), fetch_one=True
        )
        
        if not product:
            return jsonify({'error': 'Producto no encontrado'}), 404
        
        cantidad = int(data.get('cantidad', 0))
        
        if cantidad <= 0:
            return jsonify({'error': 'La cantidad debe ser mayor a 0'}), 400
        
        if product['Cantidad_Disponible'] < cantidad:
            return jsonify({'error': 'Stock insuficiente para registrar como expirado'}), 400
        
        empleado_id = session['user_id']
        empleado_exists = execute_query(
            "SELECT ID_Empleado FROM empleados WHERE ID_Empleado = %s",
            (empleado_id,), fetch_one=True
        )
        
        if not empleado_exists:
            first_empleado = execute_query(
                "SELECT ID_Empleado FROM empleados LIMIT 1",
                fetch_one=True
            )
            if first_empleado:
                empleado_id = first_empleado['ID_Empleado']
            else:
                return jsonify({'error': 'No hay empleados registrados'}), 400
        
        query = """
            INSERT INTO expirados 
            (ID_Producto, Cantidad, Fecha_Caducidad, Fecha_Registro, ID_Empleado)
            VALUES (%s, %s, %s, CURDATE(), %s)
        """
        params = (
            data.get('producto_id'),
            cantidad,
            data.get('fecha_caducidad'),
            empleado_id
        )
        
        expired_id = execute_query(query, params, commit=True)
        
        if expired_id:
            execute_query(
                "UPDATE productos SET Cantidad_Disponible = Cantidad_Disponible - %s WHERE ID_Producto = %s",
                (cantidad, data.get('producto_id')), commit=True
            )
            return jsonify({'success': True, 'message': 'Producto registrado como expirado'})
        return jsonify({'error': 'Error al registrar producto expirado'}), 500
        
    except Exception as e:
        print(f"Error registrando expirado: {e}")
        traceback.print_exc()
        return jsonify({'error': str(e)}), 500
# ==================== ELIMINAR PROVEEDORES ====================

@app.route('/api/suppliers/<int:supplier_id>', methods=['DELETE'])
@admin_required
def delete_supplier(supplier_id):
    """Elimina un proveedor (solo admin)"""
    try:
        # Verificar si el proveedor existe
        supplier = execute_query(
            "SELECT ID_Proveedor, Empresa FROM proveedores WHERE ID_Proveedor = %s",
            (supplier_id,), fetch_one=True
        )
        
        if not supplier:
            return jsonify({'error': 'Proveedor no encontrado'}), 404
        
        # Verificar si el proveedor tiene productos asociados
        products_count = execute_query(
            "SELECT COUNT(*) as total FROM productos WHERE ID_Proveedor = %s",
            (supplier_id,), fetch_one=True
        )
        
        if products_count and products_count['total'] > 0:
            return jsonify({
                'error': f'No se puede eliminar el proveedor "{supplier["Empresa"]}". Tiene {products_count["total"]} producto(s) asociado(s).',
                'has_products': True,
                'product_count': products_count['total']
            }), 400
        
        # Eliminar el proveedor
        rows_affected = execute_query(
            "DELETE FROM proveedores WHERE ID_Proveedor = %s",
            (supplier_id,), commit=True
        )
        
        if rows_affected and rows_affected > 0:
            return jsonify({'success': True, 'message': f'Proveedor "{supplier["Empresa"]}" eliminado'})
        return jsonify({'error': 'Error al eliminar proveedor'}), 500
        
    except Exception as e:
        print(f"Error eliminando proveedor: {e}")
        traceback.print_exc()
        return jsonify({'error': str(e)}), 500


# ==================== ELIMINAR EMPLEADOS ====================

@app.route('/api/employees/<int:employee_id>', methods=['DELETE'])
@admin_required
def delete_employee(employee_id):
    """Elimina un empleado (solo admin)"""
    try:
        # No permitir eliminar al propio usuario
        if employee_id == session['user_id']:
            return jsonify({'error': 'No puedes eliminar tu propia cuenta'}), 400
        
        # Verificar si el empleado existe
        employee = execute_query(
            "SELECT ID_Empleado, Nombre, Puesto FROM empleados WHERE ID_Empleado = %s",
            (employee_id,), fetch_one=True
        )
        
        if not employee:
            return jsonify({'error': 'Empleado no encontrado'}), 404
        
        # Verificar que no sea el único administrador
        if employee['Puesto'] == 'Administrador':
            admins = get_all_admins()
            if len(admins) <= 1:
                return jsonify({'error': 'No puedes eliminar al único administrador del sistema'}), 400
        
        # Verificar si el empleado tiene productos asociados
        products_count = execute_query(
            "SELECT COUNT(*) as total FROM productos WHERE ID_Empleado = %s",
            (employee_id,), fetch_one=True
        )
        
        if products_count and products_count['total'] > 0:
            # Opcional: Actualizar productos para asignarlos a otro empleado (por ejemplo, el admin actual)
            reassign_to = session['user_id']
            execute_query(
                "UPDATE productos SET ID_Empleado = %s WHERE ID_Empleado = %s",
                (reassign_to, employee_id), commit=True
            )
        
        # Verificar si el empleado tiene movimientos asociados
        movements_count = execute_query(
            "SELECT COUNT(*) as total FROM movimientos_inventario WHERE ID_Empleado = %s",
            (employee_id,), fetch_one=True
        )
        
        if movements_count and movements_count['total'] > 0:
            # Actualizar movimientos para asignarlos al admin actual
            execute_query(
                "UPDATE movimientos_inventario SET ID_Empleado = %s WHERE ID_Empleado = %s",
                (session['user_id'], employee_id), commit=True
            )
        
        # Verificar si el empleado tiene productos expirados asociados
        expired_count = execute_query(
            "SELECT COUNT(*) as total FROM expirados WHERE ID_Empleado = %s",
            (employee_id,), fetch_one=True
        )
        
        if expired_count and expired_count['total'] > 0:
            execute_query(
                "UPDATE expirados SET ID_Empleado = %s WHERE ID_Empleado = %s",
                (session['user_id'], employee_id), commit=True
            )
        
        # Eliminar el empleado
        rows_affected = execute_query(
            "DELETE FROM empleados WHERE ID_Empleado = %s",
            (employee_id,), commit=True
        )
        
        if rows_affected and rows_affected > 0:
            return jsonify({'success': True, 'message': f'Empleado "{employee["Nombre"]}" eliminado'})
        return jsonify({'error': 'Error al eliminar empleado'}), 500
        
    except Exception as e:
        print(f"Error eliminando empleado: {e}")
        traceback.print_exc()
        return jsonify({'error': str(e)}), 500

if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5000)